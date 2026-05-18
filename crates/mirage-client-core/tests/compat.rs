use std::env;
use std::net::{IpAddr, Ipv4Addr};

use mirage_client_core::{
    ClientConfig, ClientManager, LocalProxyConfig, Mode, RemoteConfig, Secret,
    DEFAULT_SHUTDOWN_DRAIN,
};

const ADDRESS_ENV: &str = "MIRAGE_TEST_ADDRESS";
const NAME_ENV: &str = "MIRAGE_TEST_SERVER_NAME";
const SECRET_ENV: &str = "MIRAGE_TEST_SECRET";
const CA_CERT_ENV: &str = "MIRAGE_TEST_CA_CERT";

#[tokio::test]
async fn warmup_existing_endpoint_when_configured() -> Result<(), Box<dyn std::error::Error>> {
    let Some(config) = compat_config()? else {
        return Ok(());
    };

    let manager = ClientManager::new();
    manager.start(config).await?;
    manager.warmup_current().await?;
    manager.stop(DEFAULT_SHUTDOWN_DRAIN).await;
    Ok(())
}

fn compat_config() -> Result<Option<ClientConfig>, Box<dyn std::error::Error>> {
    let Some(address) = env::var_os(ADDRESS_ENV) else {
        return Ok(None);
    };
    let Some(server_name) = env::var_os(NAME_ENV) else {
        return Ok(None);
    };
    let Some(secret) = env::var_os(SECRET_ENV) else {
        return Ok(None);
    };

    let ca_cert = env::var_os(CA_CERT_ENV).map(|value| value.to_string_lossy().into_owned());
    let config = ClientConfig {
        mode: Mode::LocalProxy,
        server: RemoteConfig {
            address: address.to_string_lossy().into_owned(),
            server_name: server_name.to_string_lossy().into_owned(),
            ca_cert,
            secret: Secret::from_base64(&secret.to_string_lossy())?,
            bind_interface: None,
        },
        local: Some(LocalProxyConfig {
            socks5: Some((IpAddr::V4(Ipv4Addr::LOCALHOST), 1080).into()),
            http: None,
        }),
        vpn: None,
    };
    Ok(Some(config))
}
