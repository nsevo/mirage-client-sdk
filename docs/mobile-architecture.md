# Mobile Architecture

The first SDK milestone is desktop-first. Android and iOS VPN support is not
implemented in this phase because both platforms require privileged lifecycle
components that should stay outside the Mirage protocol core.

## Current Scope

The Rust SDK currently targets:

- Windows, macOS, and Linux desktop clients.
- Local SOCKS5 and HTTP CONNECT proxies.
- A thin CLI for development and diagnostics.

This keeps the first release easy to test, package, and benchmark before adding
mobile operating-system constraints.

## Android Direction

Android VPN mode should live in an Android shell using
[`VpnService`](https://developer.android.com/reference/android/net/VpnService).
That shell is responsible for:

- Requesting user VPN consent.
- Creating the virtual network interface.
- Passing the TUN file descriptor to a packet adapter.
- Calling `VpnService.protect` for sockets that must bypass the VPN loop.
- Mirroring Android foreground-service and notification lifecycle rules.

The Rust core should not directly own Android service lifecycle. It should
expose tunnel and proxy APIs that an Android adapter can call.

## iOS Direction

iOS VPN mode should live in a Packet Tunnel Provider extension using
[`NEPacketTunnelProvider`](https://developer.apple.com/documentation/networkextension/nepackettunnelprovider).
That extension is responsible for:

- Starting and stopping the tunnel through Network Extension callbacks.
- Applying tunnel network settings.
- Reading and writing packets through `packetFlow`.
- Handling entitlement, app extension, and App Store deployment constraints.

The Rust core should remain independent from `NetworkExtension` and should be
called from a Swift or Flutter bridge layer.

## Future Adapter Shape

Mobile support should be added as adapters around the existing desktop core:

```text
Flutter / Native UI
  -> platform bridge
  -> Android VpnService or iOS NEPacketTunnelProvider
  -> packet adapter
  -> Mirage Rust SDK
  -> Mirage server
```

For Flutter, [`flutter_rust_bridge`](https://fzyzcjy.github.io/flutter_rust_bridge/)
is the preferred bridge candidate because it supports async Rust calls and
Android/iOS targets.

## TUN Strategy

Do not write a custom TCP/IP stack in the Mirage SDK. When mobile work starts,
evaluate existing packet adapters such as `tun2proxy` or `tun2socks` and choose
one based on:

- Android and iOS support.
- TUN file-descriptor or packet-flow integration.
- TCP and UDP behavior.
- Shutdown control.
- License compatibility.
- Measured performance.

Until then, the SDK should keep protocol, proxy, and lifecycle APIs small enough
that a TUN adapter can be added without breaking desktop users.
