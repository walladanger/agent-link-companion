#![allow(unsafe_code)]

//! DPAPI (`CryptProtectData` / `CryptUnprotectData`) for the current user.
//!
//! Credential Manager is the store the spec names. This module is the explicit
//! DPAPI primitive behind that store, for a blob that must be sealed without a
//! credential entry. The ciphertext is only meaningful for the same Windows
//! user. There is no machine-wide flag: `CRYPTPROTECT_LOCAL_MACHINE` would let
//! every account on the PC unwrap it.

use crate::secret_string::SecretString;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DpapiError {
    #[error("DPAPI is only available on Windows")]
    Unsupported,
    #[error("DPAPI rejected the buffer")]
    Backend,
}

/// Seal `plaintext` for the current Windows user.
pub fn protect_current_user(plaintext: &[u8]) -> Result<Vec<u8>, DpapiError> {
    #[cfg(windows)]
    {
        protect_windows(plaintext)
    }
    #[cfg(not(windows))]
    {
        let _ = plaintext;
        Err(DpapiError::Unsupported)
    }
}

/// Open a blob produced by [`protect_current_user`].
pub fn unprotect_current_user(ciphertext: &[u8]) -> Result<SecretString, DpapiError> {
    #[cfg(windows)]
    {
        unprotect_windows(ciphertext)
    }
    #[cfg(not(windows))]
    {
        let _ = ciphertext;
        Err(DpapiError::Unsupported)
    }
}

pub fn dpapi_available() -> bool {
    cfg!(windows)
}

#[cfg(windows)]
fn protect_windows(plaintext: &[u8]) -> Result<Vec<u8>, DpapiError> {
    use std::ptr;
    use windows::Win32::Foundation::LocalFree;
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    if plaintext.len() > u32::MAX as usize {
        return Err(DpapiError::Backend);
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: plaintext.len() as u32,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    unsafe {
        CryptProtectData(
            &input,
            windows::core::PWSTR::null(),
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|_| DpapiError::Backend)?;
    }
    if output.pbData.is_null() || output.cbData == 0 {
        return Err(DpapiError::Backend);
    }
    let sealed =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe {
        LocalFree(windows::Win32::Foundation::HLOCAL(output.pbData as *mut _));
    }
    Ok(sealed)
}

#[cfg(windows)]
fn unprotect_windows(ciphertext: &[u8]) -> Result<SecretString, DpapiError> {
    use std::ptr;
    use windows::Win32::Foundation::LocalFree;
    use windows::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    if ciphertext.len() > u32::MAX as usize {
        return Err(DpapiError::Backend);
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: ciphertext.len() as u32,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    unsafe {
        CryptUnprotectData(
            &input,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|_| DpapiError::Backend)?;
    }
    if output.pbData.is_null() {
        return Err(DpapiError::Backend);
    }
    let opened =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe {
        LocalFree(windows::Win32::Foundation::HLOCAL(output.pbData as *mut _));
    }
    let text = String::from_utf8(opened).map_err(|_| DpapiError::Backend)?;
    Ok(SecretString::new(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_windows_reports_unsupported() {
        if cfg!(windows) {
            return;
        }
        assert!(!dpapi_available());
        assert_eq!(
            protect_current_user(b"pepper").unwrap_err(),
            DpapiError::Unsupported
        );
    }

    /// Manual check on a signed-in Windows session. Not run in CI: the unsigned
    /// release job must not depend on a DPAPI round-trip.
    #[cfg(windows)]
    #[test]
    #[ignore = "needs a Windows user profile; run manually"]
    fn dpapi_roundtrip_current_user() {
        let sealed = protect_current_user(b"alk_test_SECRET123").unwrap();
        assert!(!sealed
            .windows(20)
            .any(|window| window == b"alk_test_SECRET123"));
        let opened = unprotect_current_user(&sealed).unwrap();
        assert_eq!(opened.expose(), "alk_test_SECRET123");
        assert_eq!(format!("{opened:?}"), "[redacted]");
    }
}
