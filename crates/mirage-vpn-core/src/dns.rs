//! Fake-IP DNS resolver.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context};
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::{rdata, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use ipnet::IpNet;
use mirage_client_core::Open;
use parking_lot::Mutex;

use crate::dialer::MirageDialer;
use crate::error::{VpnError, VpnResult};

const DEFAULT_POOL_CAPACITY: usize = 1024;
const FAKE_IP_TTL_SECS: u32 = 1;
const FAKE_IP_IDLE: Duration = Duration::from_mins(30);
const FALLBACK_TIMEOUT: Duration = Duration::from_secs(5);

/// Counters useful for tests, debugging, and FFI status payloads.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FakeIpStats {
    /// Total successful A/AAAA queries answered locally.
    pub local_hits: u64,
    /// Total queries forwarded to `dns_fallback_remote` through the tunnel.
    pub forwarded: u64,
    /// Total queries refused or rejected (e.g. NOTIMP for AXFR).
    pub refused: u64,
    /// Current pool occupancy.
    pub occupancy: usize,
    /// Pool capacity (fixed at allocator construction).
    pub capacity: usize,
}

/// Fake-IP allocator + bidirectional lookup table + DNS responder.
pub struct FakeIpResolver<D: MirageDialer + 'static> {
    inner: Arc<ResolverInner<D>>,
}

struct ResolverInner<D: MirageDialer> {
    pool: Mutex<FakeIpPool>,
    fallback: SocketAddr,
    dialer: D,
}

struct FakeIpPool {
    capacity: usize,
    free: VecDeque<Ipv4Addr>,
    by_domain: HashMap<Name, PoolEntry>,
    by_ip: HashMap<Ipv4Addr, Name>,
    stats: FakeIpStats,
}

struct PoolEntry {
    addr: Ipv4Addr,
    last_used: Instant,
}

impl<D: MirageDialer + 'static> FakeIpResolver<D> {
    /// Build a resolver from a [`mirage_client_core::VpnConfig`].
    pub fn from_config(config: &mirage_client_core::VpnConfig, dialer: D) -> VpnResult<Self> {
        Self::new(
            &config.fake_ip_cidr,
            config.dns_fallback_remote,
            dialer,
            DEFAULT_POOL_CAPACITY,
        )
    }

    /// Build a resolver with explicit parameters.
    pub fn new(
        fake_ip_cidr: &str,
        fallback: SocketAddr,
        dialer: D,
        capacity: usize,
    ) -> VpnResult<Self> {
        let cidr: IpNet = fake_ip_cidr
            .parse()
            .map_err(|err: ipnet::AddrParseError| VpnError::InvalidConfig(err.to_string()))?;
        let pool = FakeIpPool::new(cidr, capacity)?;
        Ok(Self {
            inner: Arc::new(ResolverInner {
                pool: Mutex::new(pool),
                fallback,
                dialer,
            }),
        })
    }

    /// Snapshot of pool stats. Useful for FFI status payloads.
    pub fn stats(&self) -> FakeIpStats {
        let pool = self.inner.pool.lock();
        FakeIpStats {
            occupancy: pool.by_domain.len(),
            capacity: pool.capacity,
            local_hits: pool.stats.local_hits,
            forwarded: pool.stats.forwarded,
            refused: pool.stats.refused,
        }
    }

    /// Reverse lookup: given a fake IP, return the original domain (if any).
    pub fn lookup_domain(&self, ip: Ipv4Addr) -> Option<String> {
        let mut pool = self.inner.pool.lock();
        if let Some(name) = pool.by_ip.get(&ip).cloned() {
            if let Some(entry) = pool.by_domain.get_mut(&name) {
                entry.last_used = Instant::now();
            }
            Some(format_name(&name))
        } else {
            None
        }
    }

    /// Translate a TUN destination socket address into the `host:port` form
    /// the dialer expects. IPv4 destinations inside the fake-IP pool are
    /// resolved back to their original hostname; everything else is passed
    /// through verbatim.
    pub fn resolve_target(&self, dst: SocketAddr) -> String {
        if let IpAddr::V4(v4) = dst.ip() {
            if let Some(host) = self.lookup_domain(v4) {
                return format!("{host}:{}", dst.port());
            }
        }
        dst.to_string()
    }

    /// Process one DNS query packet read off the TUN. Returns the encoded
    /// response packet ready to be written back to the TUN.
    pub async fn handle_query(&self, query_bytes: &[u8]) -> VpnResult<Vec<u8>> {
        let query = Message::from_bytes(query_bytes)
            .with_context(|| "parse DNS query")
            .map_err(VpnError::Runtime)?;
        if !matches!(query.metadata.message_type, MessageType::Query) {
            return self.refuse(&query, ResponseCode::FormErr);
        }
        if !matches!(query.metadata.op_code, OpCode::Query) {
            return self.refuse(&query, ResponseCode::NotImp);
        }
        let Some(question) = query.queries.first() else {
            return self.refuse(&query, ResponseCode::FormErr);
        };
        match question.query_type() {
            RecordType::A => {
                let name = question.name().clone();
                self.answer_a(&query, &name)
            }
            RecordType::AAAA => Self::answer_aaaa(&query),
            _ => self.forward(query_bytes, &query).await,
        }
    }

    fn answer_a(&self, query: &Message, name: &Name) -> VpnResult<Vec<u8>> {
        let addr = self.allocate(name);
        let mut response = response_skeleton(query);
        let rdata = RData::A(rdata::A(addr));
        let record = Record::from_rdata(name.clone(), FAKE_IP_TTL_SECS, rdata);
        response.add_answer(record);
        encode(&response)
    }

    fn answer_aaaa(query: &Message) -> VpnResult<Vec<u8>> {
        // NODATA for AAAA; clients fall back to A and pick a fake-IP.
        encode(&response_skeleton(query))
    }

    async fn forward(&self, raw: &[u8], query: &Message) -> VpnResult<Vec<u8>> {
        let fallback = self.inner.fallback;
        let session = match self.inner.dialer.open_udp(&fallback.to_string()).await {
            Ok(Open::Connected(session)) => session,
            Ok(Open::Rejected(status)) => {
                tracing::debug!("dns fallback rejected: {status}");
                return self.refuse(query, ResponseCode::ServFail);
            }
            Err(err) => {
                tracing::debug!("dns fallback dial error: {err:#}");
                return self.refuse(query, ResponseCode::ServFail);
            }
        };
        if let Err(err) = session.send_datagram(raw).await {
            tracing::debug!("dns fallback send error: {err:#}");
            return self.refuse(query, ResponseCode::ServFail);
        }
        match tokio::time::timeout(FALLBACK_TIMEOUT, session.recv_datagram()).await {
            Ok(Ok(Some(bytes))) => {
                let mut pool = self.inner.pool.lock();
                pool.stats.forwarded = pool.stats.forwarded.saturating_add(1);
                drop(pool);
                Ok(bytes.to_vec())
            }
            Ok(Ok(None)) => self.refuse(query, ResponseCode::ServFail),
            Ok(Err(err)) => {
                tracing::debug!("dns fallback recv error: {err:#}");
                self.refuse(query, ResponseCode::ServFail)
            }
            Err(_) => {
                tracing::debug!("dns fallback timed out");
                self.refuse(query, ResponseCode::ServFail)
            }
        }
    }

    fn refuse(&self, query: &Message, code: ResponseCode) -> VpnResult<Vec<u8>> {
        let mut response = response_skeleton(query);
        response.metadata.response_code = code;
        {
            let mut pool = self.inner.pool.lock();
            pool.stats.refused = pool.stats.refused.saturating_add(1);
        }
        encode(&response)
    }

    fn allocate(&self, name: &Name) -> Ipv4Addr {
        let mut pool = self.inner.pool.lock();
        if let Some(entry) = pool.by_domain.get_mut(name) {
            entry.last_used = Instant::now();
            let addr = entry.addr;
            pool.stats.local_hits = pool.stats.local_hits.saturating_add(1);
            return addr;
        }
        pool.evict_expired();
        if pool.free.is_empty() {
            pool.evict_oldest();
        }
        let addr = pool
            .free
            .pop_front()
            .expect("pool is non-empty after eviction");
        pool.by_domain.insert(
            name.clone(),
            PoolEntry {
                addr,
                last_used: Instant::now(),
            },
        );
        pool.by_ip.insert(addr, name.clone());
        pool.stats.local_hits = pool.stats.local_hits.saturating_add(1);
        addr
    }
}

impl FakeIpPool {
    fn new(cidr: IpNet, capacity: usize) -> VpnResult<Self> {
        let IpNet::V4(v4) = cidr else {
            return Err(VpnError::InvalidConfig(format!(
                "fake_ip_cidr {cidr} must be an IPv4 CIDR (e.g. 198.18.0.0/16)"
            )));
        };
        // Reserve the first four host addresses for a virtual gateway slot.
        let usable: Vec<Ipv4Addr> = v4.hosts().filter(|ip| ip.octets()[3] >= 4).collect();
        if usable.is_empty() {
            return Err(VpnError::InvalidConfig(format!(
                "fake_ip_cidr {cidr} has no usable host addresses"
            )));
        }
        let cap = capacity.min(usable.len()).max(8);
        let free: VecDeque<Ipv4Addr> = usable.into_iter().take(cap).collect();
        Ok(Self {
            capacity: cap,
            free,
            by_domain: HashMap::with_capacity(cap),
            by_ip: HashMap::with_capacity(cap),
            stats: FakeIpStats::default(),
        })
    }

    fn evict_expired(&mut self) {
        let cutoff = Instant::now()
            .checked_sub(FAKE_IP_IDLE)
            .expect("monotonic clock predates FAKE_IP_IDLE");
        let expired: Vec<(Name, Ipv4Addr)> = self
            .by_domain
            .iter()
            .filter(|(_, entry)| entry.last_used < cutoff)
            .map(|(k, v)| (k.clone(), v.addr))
            .collect();
        for (name, addr) in expired {
            self.by_domain.remove(&name);
            self.by_ip.remove(&addr);
            self.free.push_back(addr);
        }
    }

    fn evict_oldest(&mut self) {
        let oldest = self
            .by_domain
            .iter()
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(k, v)| (k.clone(), v.addr));
        if let Some((name, addr)) = oldest {
            self.by_domain.remove(&name);
            self.by_ip.remove(&addr);
            self.free.push_back(addr);
        }
    }
}

fn response_skeleton(query: &Message) -> Message {
    let mut response = Message::new(
        query.metadata.id,
        MessageType::Response,
        query.metadata.op_code,
    );
    response.metadata.recursion_desired = query.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.metadata.response_code = ResponseCode::NoError;
    response.metadata.authoritative = false;
    for question in &query.queries {
        response.add_query(question.clone());
    }
    response
}

fn encode(message: &Message) -> VpnResult<Vec<u8>> {
    message
        .to_bytes()
        .with_context(|| "encode DNS response")
        .map_err(|err| VpnError::Runtime(anyhow!(err)))
}

fn format_name(name: &Name) -> String {
    let mut text = name.to_utf8();
    if text.ends_with('.') {
        text.pop();
    }
    text
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use mirage_client_core::{ClientManagerError, H3Stream, Open, UdpSession};

    use super::{FakeIpResolver, MirageDialer, VpnError};

    #[derive(Debug)]
    struct NoopDialer;
    #[async_trait]
    impl MirageDialer for NoopDialer {
        async fn open_tcp(&self, _: &str) -> Result<Open<H3Stream>, ClientManagerError> {
            unimplemented!("test dialer never opens TCP")
        }
        async fn open_udp(&self, _: &str) -> Result<Open<UdpSession>, ClientManagerError> {
            unimplemented!("test dialer never opens UDP")
        }
    }

    #[test]
    fn allocates_distinct_addresses_per_domain() {
        let resolver = FakeIpResolver::new(
            "198.18.0.0/24",
            "1.1.1.1:53".parse().unwrap(),
            NoopDialer,
            64,
        )
        .expect("build resolver");
        let one: hickory_proto::rr::Name = "one.example.com.".parse().unwrap();
        let two: hickory_proto::rr::Name = "two.example.com.".parse().unwrap();
        let a = resolver.allocate(&one);
        let b = resolver.allocate(&two);
        assert_ne!(a, b);
        let again = resolver.allocate(&one);
        assert_eq!(a, again, "same domain must yield same fake-IP");
    }

    #[test]
    fn reverse_lookup_round_trips() {
        let r = FakeIpResolver::new(
            "198.18.0.0/24",
            "1.1.1.1:53".parse().unwrap(),
            NoopDialer,
            64,
        )
        .expect("build resolver");
        let name: hickory_proto::rr::Name = "example.com.".parse().unwrap();
        let ip = r.allocate(&name);
        let domain = r.lookup_domain(ip).expect("reverse lookup");
        assert_eq!(domain, "example.com");
    }

    #[test]
    fn rejects_non_v4_cidr() {
        let err = FakeIpResolver::new("::1/128", "1.1.1.1:53".parse().unwrap(), NoopDialer, 64)
            .map(|_| ())
            .expect_err("ipv6 cidr must error");
        assert!(matches!(err, VpnError::InvalidConfig(_)));
    }
}
