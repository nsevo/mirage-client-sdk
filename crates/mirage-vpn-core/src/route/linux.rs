//! Linux routes via `iproute2`'s `ip route`.

use std::process::Stdio;

use anyhow::{anyhow, Context};
use ipnet::IpNet;
use tokio::process::Command;

use super::RouteSpec;
use crate::error::{VpnError, VpnResult};

pub async fn install(spec: &RouteSpec) -> VpnResult<()> {
    run_ip_route(spec, "add").await
}

pub async fn remove(spec: &RouteSpec) -> VpnResult<()> {
    run_ip_route(spec, "del").await
}

async fn run_ip_route(spec: &RouteSpec, verb: &str) -> VpnResult<()> {
    let family = match spec.destination {
        IpNet::V4(_) => "-4",
        IpNet::V6(_) => "-6",
    };

    let mut cmd = Command::new("ip");
    cmd.arg(family)
        .arg("route")
        .arg(verb)
        .arg(spec.destination.to_string());

    if let Some(gw) = spec.gateway {
        cmd.arg("via").arg(gw.to_string());
    }
    cmd.arg("dev").arg(&spec.interface);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let output = cmd
        .output()
        .await
        .with_context(|| format!("spawn `ip {family} route {verb} {}`", spec.destination))
        .map_err(VpnError::RouteInstall)?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    if is_permission_error(&stderr) {
        Err(VpnError::PermissionDenied(format!(
            "ip {family} route {verb}: {stderr}"
        )))
    } else {
        Err(VpnError::RouteInstall(anyhow!(
            "ip {family} route {verb} {} dev {}: {stderr}",
            spec.destination,
            spec.interface
        )))
    }
}

fn is_permission_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("not permitted")
        || lower.contains("operation not permitted")
        || lower.contains("permission denied")
}
