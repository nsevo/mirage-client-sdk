use serde::Deserialize;
use thiserror::Error;

use crate::secret::{deserialize_secret, Secret};

/// Configuration errors detected before the client starts.
#[derive(Debug, Error)]
pub enum ClientConfigError {
    /// `server.address` is empty.
    #[error("server.address is empty")]
    EmptyServerAddress,
    /// `server.server_name` is empty.
    #[error("server.server_name is empty")]
    EmptyServerName,
    /// `server.address` does not end in a valid port.
    #[error("server.address must contain a port (host:port)")]
    ServerAddressMissingPort,
}

/// Top-level SDK client configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    /// Remote Mirage endpoint configuration.
    pub server: RemoteConfig,
}

impl ClientConfig {
    /// Validate configuration before opening sockets or spawning tasks.
    pub fn validate(&self) -> Result<(), ClientConfigError> {
        self.server.validate()
    }
}

/// Remote Mirage endpoint settings.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteConfig {
    /// `host:port` of the QUIC server. `host` may be an IP address or domain.
    pub address: String,
    /// SNI and certificate hostname.
    pub server_name: String,
    /// Optional PEM CA bundle for private deployments.
    pub ca_cert: Option<String>,
    /// Shared secret also configured on the Mirage server.
    #[serde(deserialize_with = "deserialize_secret")]
    pub secret: Secret,
}

impl RemoteConfig {
    /// Validate remote endpoint settings.
    pub fn validate(&self) -> Result<(), ClientConfigError> {
        if self.address.is_empty() {
            return Err(ClientConfigError::EmptyServerAddress);
        }
        if self.server_name.is_empty() {
            return Err(ClientConfigError::EmptyServerName);
        }
        if self
            .address
            .rsplit(':')
            .next()
            .is_none_or(|port| port.parse::<u16>().is_err())
        {
            return Err(ClientConfigError::ServerAddressMissingPort);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{ClientConfig, ClientConfigError, RemoteConfig};
    use crate::Secret;

    fn remote_config(address: &str) -> RemoteConfig {
        RemoteConfig {
            address: address.to_owned(),
            server_name: "example.com".to_owned(),
            ca_cert: None,
            secret: Secret::from_bytes(vec![7_u8; 32]).expect("test secret is long enough"),
        }
    }

    #[test]
    fn validates_host_port_address() {
        let config = ClientConfig {
            server: remote_config("example.com:443"),
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn rejects_missing_port() {
        let config = ClientConfig {
            server: remote_config("example.com"),
        };
        assert!(matches!(
            config.validate(),
            Err(ClientConfigError::ServerAddressMissingPort)
        ));
    }
}
