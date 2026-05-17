# Node Management

Mirage clients can have many saved nodes, but the SDK intentionally manages
only the currently active node. This keeps the Rust core small and lets each UI
choose its own storage, subscription, grouping, and selection model.

## Required SDK Features

The SDK must provide these node operations:

- Start one node from a typed `ClientConfig`.
- Stop the active node.
- Switch the active node while keeping local proxy listeners alive.
- Report whether the SDK is stopped or running.
- Test one node without making it active.
- Return a measured warmup latency for node tests.
- Open proxy traffic through the currently active node.

These features live in `ClientManager`.

## Required UI Features

The UI or app layer should own:

- Node list storage.
- Subscription import and refresh.
- Node names, groups, tags, and display order.
- Selected-node persistence.
- Manual node switching.
- Automatic selection policy.
- Batch latency testing orchestration.

The UI calls the SDK with one `ClientConfig` at a time.

## Runtime Shape

```text
UI node list
  -> selected ClientConfig
  -> ClientManager
  -> LocalProxy
  -> Mirage server
```

The local proxy should stay bound to the same local ports while
`ClientManager::switch_node` replaces the active tunnel. This lets desktop apps
continue using the same SOCKS5 or HTTP CONNECT address during node changes.

## Non-Goals

The SDK should not become a full configuration manager. It should not own:

- Subscription protocols.
- Account metadata.
- UI sorting and filtering.
- Persistent application settings.
- Provider-specific node formats.
