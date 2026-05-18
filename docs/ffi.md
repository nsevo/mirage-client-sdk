# C ABI

`mirage-client-ffi` builds `cdylib`, `staticlib`, and `rlib` artifacts and
regenerates `include/mirage_client.h` via `cbindgen` on every build.

## Lifecycle

```c
MirageRuntime *rt = mirage_runtime_new();
mirage_set_status_callback(callback, user_data);

if (mirage_runtime_start(rt, toml_config) != 0) {
    char *msg = mirage_error_message();
    /* ... */
    mirage_free_string(msg);
}

/* ... */

mirage_runtime_stop(rt);
mirage_runtime_free(rt);
```

`mirage_runtime_free` calls `stop` internally if the runtime is still
running. Every `mirage_*` function that returns an allocated string
requires the caller to release it via `mirage_free_string`.

## Status payload

JSON, NUL-terminated. Stable across SDK releases.

```json
{ "kind": "connected", "server_address": "node-1.example.com:443", "server_name": "node-1.example.com" }
{ "kind": "failed", "error_kind": "wintun-missing", "error_message": "..." }
```

`kind` values: `idle`, `config-validated`, `resolving-server`,
`adapter-creating`, `adapter-created`, `routing-installing`, `connecting`,
`connected`, `reconnecting`, `disconnecting`, `disconnected`, `failed`.

## Error codes

`mirage_error_code()` returns the stable integer from
`ClientErrorKind::code` (see `crates/mirage-client-core/src/error.rs`).
`0` means the last call succeeded.

## Threading

All FFI functions are thread-safe. The status callback runs on a
dedicated worker; the host must not call back into `mirage_runtime_*`
from inside the callback.

## `unsafe` policy

The workspace forbids `unsafe_code`. `mirage-client-ffi` is the only
crate that overrides this. Every `unsafe` block carries a `// SAFETY:`
comment naming the caller invariant it relies on.
