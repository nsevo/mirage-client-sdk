//! macOS / iOS route install/remove via `route(8)`.

use std::process::Stdio;

use anyhow::{anyhow, Context};
use ipnet::IpNet;
use tokio::process::Command;

use super::RouteSpec;
use crate::error::{VpnError, VpnResult};

pub async fn install(spec: &RouteSpec) -> VpnResult<()> {
    run_route(spec, "add").await
}

pub async fn remove(spec: &RouteSpec) -> VpnResult<()> {
    run_route(spec, "delete").await
}

async fn run_route(spec: &RouteSpec, verb: &str) -> VpnResult<()> {
    let net = spec.destination.to_string();
    let mut cmd = Command::new("route");
    cmd.arg("-n").arg(verb);
    if matches!(spec.destination, IpNet::V6(_)) {
        cmd.arg("-inet6");
    }
    cmd.arg("-net").arg(&net);
    if let Some(gw) = spec.gateway {
        cmd.arg(gw.to_string());
    } else {
        cmd.arg("-interface").arg(&spec.interface);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let output = cmd
        .output()
        .await
        .with_context(|| format!("spawn `route -n {verb} {net}`"))
        .map_err(VpnError::RouteInstall)?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    if stderr.to_ascii_lowercase().contains("not permitted") {
        Err(VpnError::PermissionDenied(format!(
            "route {verb}: {stderr}"
        )))
    } else {
        Err(VpnError::RouteInstall(anyhow!(
            "route {verb} {net} via {}: {stderr}",
            spec.interface
        )))
    }
}
