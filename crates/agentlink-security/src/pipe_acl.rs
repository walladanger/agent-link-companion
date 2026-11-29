#![allow(unsafe_code)]

//! Named-pipe ACL for the tray admin API.
//!
//! The pipe is `\\.\pipe\agentlink-hub-<SID>`. Its DACL allows that SID only.
//! The SDDL string is pure and tested everywhere. Turning it into a Windows
//! security descriptor is compiled on Windows and still needs a running
//! Windows session before the hub trusts it.

pub const PIPE_PREFIX: &str = r"\\.\pipe\agentlink-hub-";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PipeError {
    #[error("windows user sid is not an SID")]
    BadSid,
    #[error("security descriptor could not be built")]
    Descriptor,
    #[error("pipe security is only built on Windows")]
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedPipeAcl {
    pub pipe_name: String,
    pub allowed_sid: String,
    /// `O:<sid>D:P(A;;GA;;;<sid>)` — owner is the user, protected DACL, generic all.
    pub sddl: String,
}

pub fn pipe_acl_for_sid(sid: &str) -> Result<NamedPipeAcl, PipeError> {
    validate_sid(sid)?;
    Ok(NamedPipeAcl {
        pipe_name: format!("{PIPE_PREFIX}{sid}"),
        allowed_sid: sid.to_string(),
        sddl: format!("O:{sid}D:P(A;;GA;;;{sid})"),
    })
}

impl NamedPipeAcl {
    pub fn allows(&self, sid: &str) -> bool {
        sid == self.allowed_sid
    }
}

pub fn validate_sid(sid: &str) -> Result<(), PipeError> {
    let mut parts = sid.split('-');
    if parts.next() != Some("S") {
        return Err(PipeError::BadSid);
    }
    let mut count = 0;
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(PipeError::BadSid);
        }
        count += 1;
    }
    if count < 3 {
        return Err(PipeError::BadSid);
    }
    Ok(())
}

/// Ids carried in the pipe name must stay inside the SDDL-safe SID alphabet.
pub fn pipe_name_is_user_scoped(name: &str, sid: &str) -> bool {
    validate_sid(sid).is_ok() && name == format!("{PIPE_PREFIX}{sid}")
}

/// Build a self-relative security descriptor from the SDDL.
/// The returned bytes are owned. Applying them to `CreateNamedPipeW` is the
/// hub's step and was not executed here.
#[cfg(windows)]
pub fn security_descriptor_bytes(sid: &str) -> Result<Vec<u8>, PipeError> {
    use std::ptr;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::LocalFree;
    use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows::Win32::Security::PSECURITY_DESCRIPTOR;

    let acl = pipe_acl_for_sid(sid)?;
    let wide: Vec<u16> = acl.sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut descriptor = PSECURITY_DESCRIPTOR(ptr::null_mut());
    let mut size = 0u32;
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(wide.as_ptr()),
            1,
            &mut descriptor,
            Some(&mut size),
        )
        .map_err(|_| PipeError::Descriptor)?;
    }
    if descriptor.0.is_null() || size == 0 {
        return Err(PipeError::Descriptor);
    }
    let bytes =
        unsafe { std::slice::from_raw_parts(descriptor.0 as *const u8, size as usize).to_vec() };
    unsafe {
        LocalFree(windows::Win32::Foundation::HLOCAL(descriptor.0));
    }
    Ok(bytes)
}

#[cfg(not(windows))]
pub fn security_descriptor_bytes(sid: &str) -> Result<Vec<u8>, PipeError> {
    validate_sid(sid)?;
    Err(PipeError::Unsupported)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SID: &str = "S-1-5-21-100-200-300-1001";

    #[test]
    fn only_the_owner_sid_is_allowed() {
        let acl = pipe_acl_for_sid(SID).unwrap();
        assert!(acl.allows(SID));
        assert!(!acl.allows("S-1-5-21-100-200-300-1002"));
        assert!(!acl.allows("S-1-5-18"));
        assert_eq!(acl.pipe_name, format!(r"\\.\pipe\agentlink-hub-{SID}"));
        assert_eq!(acl.sddl, format!("O:{SID}D:P(A;;GA;;;{SID})"));
        assert!(acl.sddl.contains("D:P"));
        assert!(!acl.sddl.contains("WD"));
        assert!(pipe_name_is_user_scoped(&acl.pipe_name, SID));
        assert!(!acl.allows(""));
    }

    #[test]
    fn malformed_sids_are_rejected() {
        assert!(pipe_acl_for_sid("not-a-sid").is_err());
        assert!(pipe_acl_for_sid("S-1").is_err());
        assert!(pipe_acl_for_sid("S-1-5-21-abc").is_err());
    }

    #[cfg(not(windows))]
    #[test]
    fn descriptor_bytes_are_unavailable_off_windows() {
        assert_eq!(
            security_descriptor_bytes(SID).unwrap_err(),
            PipeError::Unsupported
        );
    }
}
