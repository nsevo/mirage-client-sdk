//! VPN runtime orchestration.

use std::net::ToSocketAddrs;
use std::sync::Arc;

use anyhow::anyhow;
use mirage_client_core::{
    ClientConfig, ClientManager, ClientStatus, Mode, StatusBus, DEFAULT_SHUTDOWN_DRAIN,
};
use tokio::sync::{broadcast, Mutex};

use crate::adapter::TunDevice;
use crate::bypass::{
    build_quinn_socket, detect_default_interface, BypassConfig, DefaultInterface, ServerEndpoint,
};
use crate::dns::FakeIpResolver;
use crate::error::{VpnError, VpnResult};
use crate::route::{restore, RouteState, RouteTransaction};
use crate::stack::StackDriver;

/// Running VPN runtime. Lifecycle methods are serialised behind a `Mutex`
/// so concurrent callers observe a consistent state.
pub struct VpnRuntime {
    status: StatusBus,
    state: Mutex<RuntimeState>,
}

enum RuntimeState {
    Stopped,
    Running(RunningRuntime),
}

struct RunningRuntime {
    routes: Option<RouteState>,
    manager: Arc<ClientManager>,
    driver: Option<StackDriver>,
    physical: DefaultInterface,
}

impl VpnRuntime {
    pub fn new(status: StatusBus) -> Self {
        Self {
            status,
            state: Mutex::new(RuntimeState::Stopped),
        }
    }

    pub fn status_bus(&self) -> &StatusBus {
        &self.status
    }

    pub async fn start(&self, config: ClientConfig) -> VpnResult<()> {
        let mut guard = self.state.lock().await;
        if matches!(*guard, RuntimeState::Running(_)) {
            return Err(VpnError::InvalidConfig(
                "vpn runtime already running".to_owned(),
            ));
        }
        if !matches!(config.mode, Mode::Vpn) {
            return Err(VpnError::InvalidConfig(
                "VpnRuntime requires mode = vpn".to_owned(),
            ));
        }
        config
            .validate()
            .map_err(|err| VpnError::InvalidConfig(err.to_string()))?;
        self.status.publish(ClientStatus::ConfigValidated);

        let vpn_config = config
            .vpn
            .clone()
            .ok_or_else(|| VpnError::InvalidConfig("missing [vpn] section".to_owned()))?;

        self.status.publish(ClientStatus::ResolvingServer);
        let server_endpoint = resolve_server(&config.server.address).await?;

        let physical = detect_default_interface()?
            .ok_or_else(|| VpnError::BypassRoute(anyhow!("no default route on this host")))?;

        self.status.publish(ClientStatus::AdapterCreating);
        let tun = TunDevice::create(&vpn_config)?;
        let adapter_name = tun.name().to_owned();
        let tun_index = lookup_tun_index(&adapter_name)?;
        self.status.publish(ClientStatus::AdapterCreated);

        self.status.publish(ClientStatus::RoutingInstalling);
        let mut tx = RouteTransaction::new();
        tx.install_bypass(server_endpoint.address, &physical)
            .await?;
        tx.install_excludes(&vpn_config, &physical).await?;
        tx.install_defaults(&vpn_config, &adapter_name, tun_index)
            .await?;

        let mut node_config = config.clone();
        node_config.server.bind_interface = Some(physical.name.clone());
        node_config.local = None;

        let endpoint = build_bound_endpoint(&node_config, &physical, server_endpoint)?;
        let manager = Arc::new(ClientManager::with_status_bus(self.status.clone()));
        if let Err(err) = manager.start_with_endpoint(node_config, endpoint).await {
            tx.rollback().await;
            return Err(VpnError::Runtime(anyhow!(err)));
        }

        if let Err(err) = manager.warmup_current().await {
            manager.stop(DEFAULT_SHUTDOWN_DRAIN).await;
            tx.rollback().await;
            return Err(VpnError::ServerUnreachable(anyhow!(err)));
        }

        let resolver = Arc::new(FakeIpResolver::from_config(&vpn_config, manager.clone())?);
        let driver = StackDriver::start(tun.into_device(), manager.clone(), resolver, &vpn_config)?;

        let routes = tx.commit();
        *guard = RuntimeState::Running(RunningRuntime {
            routes: Some(routes),
            manager,
            driver: Some(driver),
            physical,
        });
        Ok(())
    }

    pub async fn stop(&self) -> VpnResult<()> {
        let mut guard = self.state.lock().await;
        let running = match std::mem::replace(&mut *guard, RuntimeState::Stopped) {
            RuntimeState::Running(running) => running,
            RuntimeState::Stopped => return Ok(()),
        };
        self.status.publish(ClientStatus::Disconnecting);

        // Routes must be torn down before the TUN device is dropped: removing
        // a route through an already-destroyed interface returns ENODEV.
        if let Some(routes) = running.routes {
            restore(routes).await;
        }
        if let Some(driver) = running.driver {
            driver.shutdown().await;
        }
        running.manager.shutdown_quiet(DEFAULT_SHUTDOWN_DRAIN).await;
        self.status.publish(ClientStatus::Disconnected);
        Ok(())
    }

    /// Swap the active node without touching the TUN or routes.
    pub async fn switch_node(&self, mut config: ClientConfig) -> VpnResult<()> {
        let guard = self.state.lock().await;
        let RuntimeState::Running(running) = &*guard else {
            return Err(VpnError::Runtime(anyhow!(
                "VpnRuntime is not running; call start() first"
            )));
        };
        if !matches!(config.mode, Mode::Vpn) {
            return Err(VpnError::InvalidConfig(
                "switch_node requires mode = vpn".to_owned(),
            ));
        }
        config
            .validate()
            .map_err(|err| VpnError::InvalidConfig(err.to_string()))?;
        let physical = running.physical.clone();
        let server_endpoint = resolve_server(&config.server.address).await?;
        config.server.bind_interface = Some(physical.name.clone());
        config.local = None;
        let endpoint = build_bound_endpoint(&config, &physical, server_endpoint)?;
        running
            .manager
            .switch_node_with_endpoint(config, endpoint, DEFAULT_SHUTDOWN_DRAIN)
            .await
            .map_err(|err| VpnError::Runtime(anyhow!(err)))?;
        Ok(())
    }

    /// Block until the runtime publishes `Disconnected` or `Failed`.
    pub async fn wait_until_stopped(&self) {
        let mut rx = self.status.subscribe();
        if is_terminal(&self.status.current()) {
            return;
        }
        loop {
            match rx.recv().await {
                Ok(status) if is_terminal(&status) => return,
                Ok(_) => {}
                Err(broadcast::error::RecvError::Closed) => return,
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    if is_terminal(&self.status.current()) {
                        return;
                    }
                }
            }
        }
    }
}

fn is_terminal(status: &ClientStatus) -> bool {
    matches!(
        status,
        ClientStatus::Disconnected | ClientStatus::Failed { .. }
    )
}

fn build_bound_endpoint(
    config: &ClientConfig,
    physical: &DefaultInterface,
    server: ServerEndpoint,
) -> VpnResult<quinn::Endpoint> {
    let bypass = BypassConfig {
        interface: Some(physical.clone()),
        server,
    };
    let socket = build_quinn_socket(&bypass)?;
    let client_config = mirage_client_core::MirageClient::quic_client_config(config)
        .map_err(|err| VpnError::Runtime(anyhow!(err)))?;
    let runtime = Arc::new(quinn::TokioRuntime);
    let endpoint_config = quinn::EndpointConfig::default();
    let mut endpoint = quinn::Endpoint::new(endpoint_config, None, socket, runtime)
        .map_err(|err| VpnError::BypassRoute(anyhow!(err)))?;
    endpoint.set_default_client_config(client_config);
    Ok(endpoint)
}

async fn resolve_server(server_addr: &str) -> VpnResult<ServerEndpoint> {
    if let Ok(addr) = server_addr.parse::<std::net::SocketAddr>() {
        return Ok(ServerEndpoint {
            address: addr.ip(),
            port: addr.port(),
        });
    }
    let owned = server_addr.to_owned();
    let resolved = tokio::task::spawn_blocking(move || owned.to_socket_addrs())
        .await
        .map_err(|err| VpnError::ServerUnreachable(anyhow!(err)))?
        .map_err(|err| VpnError::ServerUnreachable(anyhow!(err)))?
        .next()
        .ok_or_else(|| VpnError::ServerUnreachable(anyhow!("no addresses for {server_addr}")))?;
    Ok(ServerEndpoint {
        address: resolved.ip(),
        port: resolved.port(),
    })
}

fn lookup_tun_index(name: &str) -> VpnResult<u32> {
    netdev::get_interfaces()
        .into_iter()
        .find(|iface| iface.name == name)
        .map(|iface| iface.index)
        .ok_or_else(|| {
            VpnError::AdapterCreate(anyhow!(
                "TUN adapter {name:?} has no kernel interface index"
            ))
        })
}
