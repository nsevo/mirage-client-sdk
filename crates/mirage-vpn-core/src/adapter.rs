//! TUN adapter creation.

use anyhow::{anyhow, Context};
use ipnet::IpNet;
use mirage_client_core::VpnConfig;
use tun::{AbstractDevice, AsyncDevice};

use crate::error::{VpnError, VpnResult};

/// Owned async TUN device handle.
pub struct TunDevice {
    device: AsyncDevice,
    name: String,
    mtu: u16,
}

impl TunDevice {
    /// Create the TUN/Wintun adapter from the SDK config.
    pub fn create(config: &VpnConfig) -> VpnResult<Self> {
        let ipv4: IpNet = config
            .ipv4_cidr
            .parse()
            .map_err(|err: ipnet::AddrParseError| VpnError::InvalidConfig(err.to_string()))?;
        let IpNet::V4(ipv4) = ipv4 else {
            return Err(VpnError::InvalidConfig(format!(
                "ipv4_cidr {ipv4} is not IPv4"
            )));
        };

        let mut builder = tun::Configuration::default();
        builder
            .tun_name(&config.adapter_name)
            .address(ipv4.addr())
            .netmask(ipv4.netmask())
            .mtu(config.mtu)
            .up();

        let device = tun::create_as_async(&builder).map_err(map_tun_error)?;
        let name = device
            .tun_name()
            .context("read TUN name")
            .map_err(VpnError::AdapterCreate)?;

        Ok(Self {
            device,
            name,
            mtu: config.mtu,
        })
    }

    /// Consume the wrapper and return the async device for the IP stack.
    pub fn into_device(self) -> AsyncDevice {
        self.device
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn mtu(&self) -> u16 {
        self.mtu
    }
}

fn map_tun_error(err: tun::Error) -> VpnError {
    let text = err.to_string();
    if text.contains("Permission denied") || text.contains("not permitted") {
        return VpnError::PermissionDenied(text);
    }
    if cfg!(target_os = "windows") && (text.contains("wintun") || text.contains("WinTun")) {
        return VpnError::WintunMissing(anyhow!(text));
    }
    VpnError::AdapterCreate(anyhow!(err))
}
