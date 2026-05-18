# VPN Architecture

## Crates

- `mirage-client-core` — protocol layer (QUIC + HTTP/3 CONNECT / CONNECT-UDP,
  auth, UDP framing, status bus, typed config).
- `mirage-vpn-core` — TUN data path: `ipstack` driver, fake-IP DNS, system
  route takeover, reentry-protected QUIC endpoint, `VpnRuntime`.
- `mirage-client-ffi` — C ABI shim. Only crate that opts out of
  `unsafe_code = "forbid"`.
- `mirage-local-proxy` — SOCKS5 / HTTP CONNECT listeners (TCP + UDP
  ASSOCIATE).
- `mirage-client-cli` — operator harness for both modes.

## Data path

```
TUN <-> tun <-> ipstack <-> per-flow tasks <-> MirageDialer
                                                 |
                                                 v
                                          HTTP/3 CONNECT
                                          HTTP/3 CONNECT-UDP
```

`ipstack` exposes accepted flows as `IpStackTcpStream` / `IpStackUdpStream`
with `peer_addr` set to the original TUN destination. The driver dispatches
per peer-port:

- UDP/53 — local fake-IP resolver. A records return a fake IP from
  `fake_ip_cidr`; other record types are forwarded through the tunnel to
  `vpn.dns_fallback_remote`. No DNS query ever leaves the device via the
  physical NIC.
- TCP and other UDP — `MirageDialer.open_tcp` / `open_udp`. Destinations
  inside the fake-IP pool are reverse-mapped to the original hostname; real
  IPs are passed through verbatim.

## Reentry protection

`VpnRuntime::start` performs every step transactionally:

1. Resolve server endpoint.
2. Detect default physical interface (`netdev`).
3. Open the TUN adapter.
4. Install bypass `/32` for the server IP, user excludes, then defaults
   through the TUN.
5. Build the QUIC out-socket via `socket2` and bind it to the physical
   interface using `SO_BINDTODEVICE` (Linux), `IP_BOUND_IF` /
   `IPV6_BOUND_IF` (macOS / iOS), or `IP_UNICAST_IF` / `IPV6_UNICAST_IF`
   (Windows).
6. Start the `ClientManager` against that endpoint and warm up.
7. Spawn the `ipstack` driver.

Any failure rolls back every preceding step. `stop()` tears down in reverse:
routes first (while the TUN is still alive so kernel route removal succeeds),
then the stack driver (drops the TUN), then the QUIC tunnel.

## Per-flow model

Each accepted TCP / UDP flow becomes one tokio task that bridges
`IpStackTcpStream` ↔ `H3Stream` (or `IpStackUdpStream` ↔ `UdpSession`).
All per-flow tasks share the driver's `CancellationToken`, so `stop()`
aborts every in-flight flow without waiting for the upstream session to
drain.

## QUIC tuning

- BBR congestion control.
- Stream window 64 MiB, connection window 256 MiB / 256 MiB to cover a
  1 Gbps × 500 ms BDP.
- Keep-alive 15 s, idle timeout 1 min.

## Wintun

`wintun.dll` is not bundled. The Windows host app must ship it next to
the binary. `TunDevice::create` returns `ClientErrorKind::WintunMissing`
when the driver is absent.
