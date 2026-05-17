//! Bearer token generation used by Mirage clients.
//!
//! A token is `base64url-no-pad(HMAC-SHA256(secret, epoch_minute_be))`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::Secret;

type HmacSha256 = Hmac<Sha256>;

fn compute(secret: &Secret, epoch_minute: u64) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(secret.expose()).expect("HMAC accepts any key length");
    mac.update(&epoch_minute.to_be_bytes());
    let out = mac.finalize().into_bytes();
    let mut buf = [0_u8; 32];
    buf.copy_from_slice(&out);
    buf
}

/// Build a fresh Bearer token for the current minute.
pub fn make_bearer(secret: &Secret, now_unix_secs: u64) -> String {
    let minute = now_unix_secs / 60;
    URL_SAFE_NO_PAD.encode(compute(secret, minute))
}

#[cfg(test)]
mod tests {
    use super::make_bearer;
    use crate::Secret;

    fn secret() -> Secret {
        Secret::from_bytes(vec![7_u8; 32]).expect("test secret is long enough")
    }

    #[test]
    fn token_is_stable_within_same_minute() {
        assert_eq!(
            make_bearer(&secret(), 1_700_000_000),
            make_bearer(&secret(), 1_700_000_039)
        );
    }

    #[test]
    fn token_changes_across_minutes() {
        assert_ne!(
            make_bearer(&secret(), 1_700_000_000),
            make_bearer(&secret(), 1_700_000_040)
        );
    }
}
