# Mirage Client SDK

Public Rust client SDK for the Mirage protocol.

## Crates

```
mirage-client-core  protocol layer: QUIC + HTTP/3 CONNECT / CONNECT-UDP, auth, status
mirage-vpn-core     TUN data path: ipstack + fake-IP DNS + route takeover
mirage-local-proxy  SOCKS5 + HTTP CONNECT listeners (incl. UDP ASSOCIATE)
mirage-client-ffi   C ABI for host UIs (cdylib / staticlib + include/mirage_client.h)
mirage-client-cli   operator CLI driving either mode from one TOML file
```

## Docs

```
docs/node-management.md     active-node lifecycle exposed by ClientManager
docs/vpn-architecture.md    VPN/TUN data path and reentry protection
docs/ffi.md                 C ABI reference
```

## Build

```bash
cargo build --workspace --all-features
```

## Verify

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test  --workspace --all-features
```

## Optional compat test

Skipped unless every variable is set:

```bash
MIRAGE_TEST_ADDRESS=example.com:443 \
MIRAGE_TEST_SERVER_NAME=example.com \
MIRAGE_TEST_SECRET=base64-secret \
cargo test -p mirage-client-core --test compat
```
