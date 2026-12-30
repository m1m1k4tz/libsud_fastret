//! MIT-licensed Rust FFI bindings to `libogi_verify.a` (OpenSSL libcrypto-only, zero `libtss2`).

use std::ffi::CStr;
use std::os::raw::{c_char, c_int};

#[repr(C)]
#[derive(Clone)]
pub struct OgiTcgBootClaims {
    pub secure_boot_seen: bool,
    pub secure_boot_enabled: bool,
    pub has_pk: bool,
    pub has_db: bool,
    pub has_dbx: bool,
    pub cmdline_seen: bool,
    pub cmdline_lockdown: bool,
    pub cmdline_iommu_strict: bool,
    pub cmdline_lsm_bpf: bool,
    pub cmdline_sig_enforce: bool,
    pub cmdline: [c_char; 256],
}

#[repr(C)]
#[derive(Clone)]
pub struct OgiVerifyResult {
    pub valid: bool,
    pub tpm2_signed: bool,
    pub claims_bound: bool,
    pub event_log_present: bool,
    pub event_log_replayed: bool,
    pub event_log_matches_pcrs: bool,
    pub event_log_entries: u32,
    pub posture_mask: u32,
    pub ebpf_active: u32,
    pub pcr_mask: u32,
    pub pcr_count: u16,
    pub firmware_version: u32,
    pub reset_count: u32,
    pub restart_count: u32,
    pub safe: u8,
    pub tpm_clock: u64,
    pub ak_pub: [u8; 65],
    pub ak_sha256: [u8; 32],
    pub pcr_digest: [u8; 32],
    pub pcr_values: [[u8; 32]; 8],
    pub boot_claims: OgiTcgBootClaims,
    pub error: [c_char; 192],
}

extern "C" {
    fn ogi_verify_quote_bundle(
        buf: *const u8,
        len: usize,
        expected_nonce: *const u8,
        require_tpm2: bool,
        out: *mut OgiVerifyResult,
    ) -> c_int;

    fn ogi_make_credential(
        ek_pub: *const u8,
        ek_pub_len: usize,
        ak_name: *const u8,
        ak_name_len: usize,
        secret: *const u8,
        secret_len: usize,
        cred_blob_out: *mut u8,
        cred_blob_len_io: *mut usize,
        enc_secret_out: *mut u8,
        enc_secret_len_io: *mut usize,
        err_out: *mut c_char,
        err_cap: usize,
    ) -> c_int;
}

/// Verify a binary `.ogiq` TPM 2.0 Quote bundle produced by `sud-attestd`.
pub fn verify_quote_bundle(
    bundle: &[u8],
    expected_nonce: Option<&[u8; 32]>,
    require_tpm2: bool,
) -> Result<OgiVerifyResult, String> {
    let mut out = unsafe { std::mem::zeroed::<OgiVerifyResult>() };
    let nonce_ptr = match expected_nonce {
        Some(n) => n.as_ptr(),
        None => std::ptr::null(),
    };
    let rc = unsafe {
        ogi_verify_quote_bundle(bundle.as_ptr(), bundle.len(), nonce_ptr, require_tpm2, &mut out)
    };
    if rc != 0 {
        let msg = unsafe { CStr::from_ptr(out.error.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        return Err(msg);
    }
    Ok(out)
}

/// Pure-OpenSSL TPM 2.0 MakeCredential challenge for `ogi_activate_credential()`.
pub fn make_credential(
    ek_pub: &[u8],
    ak_name: &[u8],
    secret: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut cred_blob = vec![0u8; 128];
    let mut enc_secret = vec![0u8; 256];
    let mut clen = cred_blob.len();
    let mut slen = enc_secret.len();
    let mut err_buf = [0 as c_char; 192];
    let rc = unsafe {
        ogi_make_credential(
            ek_pub.as_ptr(),
            ek_pub.len(),
            ak_name.as_ptr(),
            ak_name.len(),
            secret.as_ptr(),
            secret.len(),
            cred_blob.as_mut_ptr(),
            &mut clen,
            enc_secret.as_mut_ptr(),
            &mut slen,
            err_buf.as_mut_ptr(),
            err_buf.len(),
        )
    };
    if rc != 0 {
        let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        return Err(msg);
    }
    cred_blob.truncate(clen);
    enc_secret.truncate(slen);
    Ok((cred_blob, enc_secret))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_malformed_bundle() {
        let err = verify_quote_bundle(&[1, 2, 3, 4], None, true).err();
        assert!(err.is_some());
    }
}
