//! TUN data path for the Mirage client SDK.

mod adapter;
mod bypass;
mod dialer;
mod dns;
mod error;
mod route;
mod runtime;
mod stack;

pub use adapter::TunDevice;
pub use bypass::{detect_default_interface, BypassConfig, ServerEndpoint};
pub use dialer::MirageDialer;
pub use dns::{FakeIpResolver, FakeIpStats};
pub use error::{VpnError, VpnResult};
pub use route::{RouteState, RouteTransaction};
pub use runtime::VpnRuntime;
