//! Current-user SID and a security descriptor that allows only that SID.
//!
//! Compiled on Windows only. The ACL is what stops another local account
//! from opening the admin pipe. That denial still needs a second Windows
//! account to verify; this module is typechecked with the Windows target.

#![cfg(windows)]

use std::ffi::c_void;

use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
};
use windows::Win32::Security::{
    GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::error::Error;

pub fn current_user_sid() -> Result<String, Error> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
            .map_err(|err| Error::message(format!("OpenProcessToken: {err}")))?;
        let sid = read_sid(token);
        let _ = CloseHandle(token);
        sid
    }
}

unsafe fn read_sid(token: HANDLE) -> Result<String, Error> {
    let mut needed = 0u32;
    let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
    if needed == 0 {
        return Err(Error::message("GetTokenInformation returned no SID"));
    }
    let mut buffer = vec![0u8; needed as usize];
    GetTokenInformation(
        token,
        TokenUser,
        Some(buffer.as_mut_ptr().cast()),
        needed,
        &mut needed,
    )
    .map_err(|err| Error::message(format!("GetTokenInformation: {err}")))?;
    let user = &*(buffer.as_ptr() as *const TOKEN_USER);
    let mut text = PWSTR::null();
    ConvertSidToStringSidW(user.User.Sid, &mut text)
        .map_err(|err| Error::message(format!("ConvertSidToStringSid: {err}")))?;
    let sid = text
        .to_string()
        .map_err(|_| Error::message("user SID is not valid Unicode"))?;
    let _ = LocalFree(Some(HLOCAL(text.as_ptr() as *mut c_void)));
    if sid.is_empty() {
        return Err(Error::message("user SID was empty"));
    }
    Ok(sid)
}

pub struct UserSecurity {
    descriptor: PSECURITY_DESCRIPTOR,
    attributes: SECURITY_ATTRIBUTES,
}

impl UserSecurity {
    pub fn as_mut_ptr(&mut self) -> *mut c_void {
        (&mut self.attributes as *mut SECURITY_ATTRIBUTES).cast()
    }

    pub fn free(&mut self) {
        if !self.descriptor.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.descriptor.0)));
            }
            self.descriptor = PSECURITY_DESCRIPTOR::default();
        }
    }
}

impl Drop for UserSecurity {
    fn drop(&mut self) {
        self.free();
    }
}

pub fn user_only_security() -> Result<UserSecurity, Error> {
    let sid = current_user_sid()?;
    // Protected DACL, generic-all for this SID, nobody else.
    let sddl = format!("D:P(A;;GA;;;{sid})");
    let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            windows::core::PCWSTR(wide.as_ptr()),
            1,
            &mut descriptor,
            None,
        )
        .map_err(|err| Error::message(format!("security descriptor: {err}")))?;
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: false.into(),
    };
    Ok(UserSecurity {
        descriptor,
        attributes,
    })
}
