//! Stable C-ABI error codes shared with host UIs.

use std::ffi::CString;
use std::os::raw::c_char;
use std::sync::Mutex;

use mirage_client_core::ClientErrorKind;
use mirage_vpn_core::VpnError;

static LAST_ERROR: Mutex<Option<LastError>> = Mutex::new(None);

#[derive(Clone)]
struct LastError {
    code: i32,
    message: String,
}

pub(crate) fn record(kind: ClientErrorKind, message: impl Into<String>) {
    let next = LastError {
        code: kind.code(),
        message: message.into(),
    };
    *LAST_ERROR.lock().expect("ffi error mutex poisoned") = Some(next);
}

pub(crate) fn record_vpn(err: &VpnError) {
    record(err.kind(), err.to_string());
}

pub(crate) fn clear() {
    *LAST_ERROR.lock().expect("ffi error mutex poisoned") = None;
}

/// Return the integer code of the last error produced by this thread's
/// FFI calls, or `0` when the last call succeeded. Stable across SDK
/// releases.
#[no_mangle]
pub extern "C" fn mirage_error_code() -> i32 {
    LAST_ERROR
        .lock()
        .expect("ffi error mutex poisoned")
        .as_ref()
        .map_or(0, |e| e.code)
}

/// Return a freshly-allocated, NUL-terminated UTF-8 string describing the
/// last error, or NULL when the last call succeeded. The caller must free
/// the returned pointer with [`mirage_free_string`].
#[no_mangle]
pub extern "C" fn mirage_error_message() -> *mut c_char {
    let guard = LAST_ERROR.lock().expect("ffi error mutex poisoned");
    let Some(error) = guard.as_ref() else {
        return std::ptr::null_mut();
    };
    let bytes: Vec<u8> = error.message.bytes().filter(|b| *b != 0).collect();
    CString::new(bytes).map_or(std::ptr::null_mut(), CString::into_raw)
}

/// Free a string returned by any `mirage_*` function. NULL is a no-op.
///
/// # Safety
///
/// `ptr` must have been returned by a previous `mirage_*` call and must not
/// have been freed already.
#[no_mangle]
pub unsafe extern "C" fn mirage_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: caller contract.
    unsafe { drop(CString::from_raw(ptr)) };
}
