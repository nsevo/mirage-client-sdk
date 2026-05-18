//! Status callback marshalling.

use std::ffi::CString;
use std::os::raw::{c_char, c_void};
use std::sync::Mutex;

use mirage_client_core::ClientStatus;
use serde::Serialize;

/// C-ABI status callback. The `payload` pointer is valid for the duration
/// of the call only; the host must not retain or free it. Pass a NULL
/// function pointer to [`super::mirage_set_status_callback`] to unset.
pub type StatusCallback = Option<extern "C" fn(payload: *const c_char, user_data: *mut c_void)>;

#[derive(Clone, Copy)]
pub(crate) struct CallbackEntry {
    pub callback: extern "C" fn(payload: *const c_char, user_data: *mut c_void),
    pub user_data: usize,
}

// SAFETY: the contained function pointer and `usize` are Send + Sync; the
// host accepts by contract that the callback runs on the SDK's listener
// thread and must not re-enter the SDK.
unsafe impl Send for CallbackEntry {}
unsafe impl Sync for CallbackEntry {}

static CALLBACK: Mutex<Option<CallbackEntry>> = Mutex::new(None);

pub(crate) fn install(callback: Option<CallbackEntry>) {
    *CALLBACK.lock().expect("status callback mutex poisoned") = callback;
}

pub(crate) fn dispatch(status: &ClientStatus) {
    let entry = match CALLBACK.lock() {
        Ok(guard) => *guard,
        Err(_) => return,
    };
    let Some(entry) = entry else {
        return;
    };
    let json = match encode_status(status) {
        Ok(json) => json,
        Err(err) => {
            tracing::warn!("dropping status event: encode failed: {err}");
            return;
        }
    };
    (entry.callback)(json.as_ptr(), entry.user_data as *mut c_void);
    drop(json);
}

#[derive(Serialize)]
struct StatusPayload<'a> {
    kind: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    server_address: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    server_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_kind: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_message: Option<&'a str>,
}

fn encode_status(status: &ClientStatus) -> anyhow::Result<CString> {
    let payload = match status {
        ClientStatus::Connecting {
            server_address,
            server_name,
        }
        | ClientStatus::Connected {
            server_address,
            server_name,
        }
        | ClientStatus::Reconnecting {
            server_address,
            server_name,
        } => StatusPayload {
            kind: status.as_str(),
            server_address: Some(server_address),
            server_name: Some(server_name),
            error_kind: None,
            error_message: None,
        },
        ClientStatus::Failed { kind, message } => StatusPayload {
            kind: status.as_str(),
            server_address: None,
            server_name: None,
            error_kind: Some(kind.as_str()),
            error_message: Some(message),
        },
        _ => StatusPayload {
            kind: status.as_str(),
            server_address: None,
            server_name: None,
            error_kind: None,
            error_message: None,
        },
    };
    let json = serde_json::to_string(&payload)?;
    Ok(CString::new(json)?)
}

pub(crate) fn snapshot_to_json(status: &ClientStatus) -> anyhow::Result<CString> {
    encode_status(status)
}
