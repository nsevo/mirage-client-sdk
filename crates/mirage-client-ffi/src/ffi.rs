//! Opaque `MirageRuntime` handle.

use std::ffi::{c_char, c_int, c_void, CStr};
use std::sync::Arc;
use std::thread::JoinHandle;

use mirage_client_core::{ClientConfig, ClientErrorKind, Mode, StatusBus};
use mirage_vpn_core::VpnRuntime;
use tokio::runtime::{Builder, Runtime as TokioRuntime};
use tokio::sync::oneshot;

use crate::{error, status};

/// Opaque handle to a Mirage runtime instance.
pub struct Runtime {
    tokio: TokioRuntime,
    inner: Arc<VpnRuntime>,
    status_bus: StatusBus,
    listener: Option<JoinHandle<()>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

/// Allocate a new runtime instance.
///
/// Returns a non-null pointer on success, or null on allocation failure.
/// The returned pointer must eventually be freed with
/// [`mirage_runtime_free`].
#[no_mangle]
pub extern "C" fn mirage_runtime_new() -> *mut Runtime {
    let tokio = match Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .thread_name("mirage-rt")
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            error::record(ClientErrorKind::RuntimeError, format!("tokio build: {err}"));
            return std::ptr::null_mut();
        }
    };

    let status_bus = StatusBus::new();
    let inner = Arc::new(VpnRuntime::new(status_bus.clone()));
    let (shutdown_tx, shutdown_rx) = oneshot::channel();

    let bus_clone = status_bus.clone();
    let listener = std::thread::Builder::new()
        .name("mirage-status".into())
        .spawn(move || run_status_listener(bus_clone, shutdown_rx))
        .ok();

    let boxed = Box::new(Runtime {
        tokio,
        inner,
        status_bus,
        listener,
        shutdown_tx: Some(shutdown_tx),
    });
    error::clear();
    Box::into_raw(boxed)
}

/// Free a runtime instance. Safe to call with NULL.
///
/// # Safety
///
/// `runtime` must have been returned by [`mirage_runtime_new`] and not
/// freed yet. After this call the pointer is dangling.
#[no_mangle]
pub unsafe extern "C" fn mirage_runtime_free(runtime: *mut Runtime) {
    if runtime.is_null() {
        return;
    }
    // SAFETY: by the contract above, `runtime` was produced by
    // `Box::into_raw` inside this crate and has not been freed.
    let mut owned = unsafe { Box::from_raw(runtime) };
    if let Some(tx) = owned.shutdown_tx.take() {
        let _ = tx.send(());
    }
    let inner = owned.inner.clone();
    owned.tokio.block_on(async move {
        let _ = inner.stop().await;
    });
    if let Some(listener) = owned.listener.take() {
        let _ = listener.join();
    }
    drop(owned);
}

/// Install a status callback. Pass `callback = NULL` to remove the current
/// callback. `user_data` is opaque to the SDK and is passed back to the
/// callback as-is.
///
/// # Safety
///
/// `user_data` must remain valid for as long as the callback is installed.
#[no_mangle]
pub unsafe extern "C" fn mirage_set_status_callback(
    callback: status::StatusCallback,
    user_data: *mut c_void,
) {
    match callback {
        Some(callback) => status::install(Some(status::CallbackEntry {
            callback,
            user_data: user_data as usize,
        })),
        None => status::install(None),
    }
}

/// Start the runtime with the provided TOML configuration (NUL-terminated).
/// Blocks until the QUIC tunnel has been warmed up (or fails).
///
/// Returns `0` on success, `-1` on failure. The host can inspect
/// [`super::mirage_error_code`] and `mirage_error_message` to learn what
/// went wrong.
///
/// # Safety
///
/// `runtime` must be a valid handle, and `config_toml` must point to a
/// readable, NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn mirage_runtime_start(
    runtime: *mut Runtime,
    config_toml: *const c_char,
) -> c_int {
    if runtime.is_null() || config_toml.is_null() {
        error::record(ClientErrorKind::InvalidConfig, "null pointer argument");
        return -1;
    }
    // SAFETY: `runtime` is a valid handle by the contract above.
    let runtime_ref: &mut Runtime = unsafe { &mut *runtime };
    // SAFETY: `config_toml` is a NUL-terminated UTF-8 string by the contract above.
    let toml_str = unsafe { CStr::from_ptr(config_toml) };
    let toml_str = match toml_str.to_str() {
        Ok(s) => s,
        Err(err) => {
            error::record(ClientErrorKind::InvalidConfig, format!("toml utf-8: {err}"));
            return -1;
        }
    };
    let config: ClientConfig = match toml::from_str(toml_str) {
        Ok(c) => c,
        Err(err) => {
            error::record(ClientErrorKind::InvalidConfig, format!("toml parse: {err}"));
            return -1;
        }
    };
    if !matches!(config.mode, Mode::Vpn) {
        error::record(
            ClientErrorKind::InvalidConfig,
            "FFI runtime requires mode = vpn",
        );
        return -1;
    }
    let inner = runtime_ref.inner.clone();
    match runtime_ref.tokio.block_on(inner.start(config)) {
        Ok(()) => {
            error::clear();
            0
        }
        Err(err) => {
            error::record_vpn(&err);
            -1
        }
    }
}

/// Stop the runtime. Returns `0` on success, `-1` on failure.
///
/// # Safety
///
/// `runtime` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn mirage_runtime_stop(runtime: *mut Runtime) -> c_int {
    if runtime.is_null() {
        error::record(ClientErrorKind::InvalidConfig, "null runtime pointer");
        return -1;
    }
    // SAFETY: caller contract.
    let runtime_ref: &mut Runtime = unsafe { &mut *runtime };
    let inner = runtime_ref.inner.clone();
    match runtime_ref.tokio.block_on(inner.stop()) {
        Ok(()) => {
            error::clear();
            0
        }
        Err(err) => {
            error::record_vpn(&err);
            -1
        }
    }
}

/// Switch to a new Mirage node without rebuilding the TUN / routes.
///
/// # Safety
///
/// `runtime` must be a valid handle and `config_toml` must point to a
/// readable, NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn mirage_runtime_switch_node(
    runtime: *mut Runtime,
    config_toml: *const c_char,
) -> c_int {
    if runtime.is_null() || config_toml.is_null() {
        error::record(ClientErrorKind::InvalidConfig, "null pointer argument");
        return -1;
    }
    // SAFETY: caller contract.
    let runtime_ref: &mut Runtime = unsafe { &mut *runtime };
    // SAFETY: caller contract guarantees NUL-terminated UTF-8.
    let toml_str = unsafe { CStr::from_ptr(config_toml) };
    let toml_str = match toml_str.to_str() {
        Ok(s) => s,
        Err(err) => {
            error::record(ClientErrorKind::InvalidConfig, format!("toml utf-8: {err}"));
            return -1;
        }
    };
    let config: ClientConfig = match toml::from_str(toml_str) {
        Ok(c) => c,
        Err(err) => {
            error::record(ClientErrorKind::InvalidConfig, format!("toml parse: {err}"));
            return -1;
        }
    };
    let inner = runtime_ref.inner.clone();
    match runtime_ref.tokio.block_on(inner.switch_node(config)) {
        Ok(()) => {
            error::clear();
            0
        }
        Err(err) => {
            error::record_vpn(&err);
            -1
        }
    }
}

/// Return the current status as a freshly-allocated JSON string. The
/// caller must free the pointer with [`super::mirage_free_string`].
///
/// Returns NULL on failure (very rare; only when JSON encoding itself
/// fails).
///
/// # Safety
///
/// `runtime` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn mirage_runtime_get_status_json(runtime: *mut Runtime) -> *mut c_char {
    if runtime.is_null() {
        error::record(ClientErrorKind::InvalidConfig, "null runtime pointer");
        return std::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let runtime_ref: &Runtime = unsafe { &*runtime };
    let snapshot = runtime_ref.status_bus.current();
    match status::snapshot_to_json(&snapshot) {
        Ok(cstring) => cstring.into_raw(),
        Err(err) => {
            error::record(
                ClientErrorKind::RuntimeError,
                format!("status encode: {err}"),
            );
            std::ptr::null_mut()
        }
    }
}

fn run_status_listener(bus: StatusBus, mut shutdown: oneshot::Receiver<()>) {
    let rt = match Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(err) => {
            tracing::error!("status listener tokio build failed: {err}");
            return;
        }
    };
    rt.block_on(async move {
        let mut rx = bus.subscribe();
        status::dispatch(&bus.current());
        loop {
            tokio::select! {
                _ = &mut shutdown => return,
                event = rx.recv() => {
                    match event {
                        Ok(status) => status::dispatch(&status),
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => {
                            tracing::warn!("status listener lagged; {missed} events dropped");
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                    }
                }
            }
        }
    });
}
