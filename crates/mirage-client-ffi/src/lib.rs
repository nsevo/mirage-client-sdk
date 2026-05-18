//! C ABI for the Mirage client SDK.

mod error;
mod ffi;
mod status;

pub use error::{mirage_error_code, mirage_error_message, mirage_free_string};
pub use ffi::{
    mirage_runtime_free, mirage_runtime_get_status_json, mirage_runtime_new, mirage_runtime_start,
    mirage_runtime_stop, mirage_runtime_switch_node, mirage_set_status_callback, Runtime,
};

/// Library version as a static NUL-terminated C string. The caller must not
/// free it.
#[no_mangle]
pub extern "C" fn mirage_version() -> *const std::os::raw::c_char {
    static VERSION: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();
    VERSION.as_ptr().cast::<std::os::raw::c_char>()
}
