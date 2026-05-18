//! Windows route install/remove via `netsh interface ipv{4,6} {add,delete} route`.

use std::process::Stdio;

use anyhow::{anyhow, Context};
use ipnet::IpNet;
use tokio::process::Command;

use super::RouteSpec;
use crate::error::{VpnError, VpnResult};

pub async fn install(spec: &RouteSpec) -> VpnResult<()> {
    run_netsh(spec, "add").await
}

pub async fn remove(spec: &RouteSpec) -> VpnResult<()> {
    run_netsh(spec, "delete").await
}

async fn run_netsh(spec: &RouteSpec, verb: &str) -> VpnResult<()> {
    let family = match spec.destination {
        IpNet::V4(_) => "ipv4",
        IpNet::V6(_) => "ipv6",
    };
    let destination = spec.destination.to_string();
    let interface = if spec.interface.is_empty() {
        spec.interface_index.to_string()
    } else {
        spec.interface.clone()
    };
    let mut cmd = Command::new("netsh");
    cmd.arg("interface")
        .arg(family)
        .arg(verb)
        .arg("route")
        .arg(&destination)
        .arg(&interface);
    if let Some(gw) = spec.gateway {
        cmd.arg(gw.to_string());
    }
    cmd.arg("store=active");
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let output = cmd
        .output()
        .await
        .with_context(|| format!("spawn `netsh interface {family} {verb} route`"))
        .map_err(VpnError::RouteInstall)?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let combined = format!("{stdout}\n{stderr}").trim().to_owned();
    if combined.to_ascii_lowercase().contains("access is denied") {
        Err(VpnError::PermissionDenied(format!(
            "netsh interface {family} {verb} route: {combined}"
        )))
    } else {
        Err(VpnError::RouteInstall(anyhow!(
            "netsh interface {family} {verb} route {destination} {interface}: {combined}"
        )))
    }
}
