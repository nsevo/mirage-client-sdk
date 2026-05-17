# Mirage Client SDK

Mirage Client SDK is the public Rust client integration layer for Mirage.

The first milestone targets Windows, macOS, and Linux through local SOCKS5 and
HTTP CONNECT proxies. Android and iOS support is designed separately so the
Rust core stays independent from platform VPN lifecycles.

## Repository Layout

```text
crates/
  mirage-client-core/  protocol config, auth, and HTTP/3 CONNECT tunnel
  mirage-local-proxy/  local SOCKS5 and HTTP CONNECT proxy lifecycle
  mirage-client-cli/   thin desktop command-line wrapper
docs/
  mobile-architecture.md
  node-management.md
```

## Node Management

The SDK manages the active node lifecycle through `ClientManager`. UI layers own
node lists, subscriptions, groups, sorting, and persistence. See
`docs/node-management.md`.

## Protocol Version

The SDK exposes `PROTOCOL_VERSION` from `mirage-client-core` for application
compatibility checks. It is not sent as a standalone tunnel header.

## Build

```bash
cargo build --all-targets --all-features
```

## Verification

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
```
