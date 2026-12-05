//! Windows DPAPI protection for PQC private keys.
//!
//! This is the only module allowed to contain `unsafe` code. It is a thin
//! wrapper over `CryptProtectData`/`CryptUnprotectData` with a fixed
//! application entropy. DPAPI is user-scoped at-rest protection, not an HSM:
//! any process running as the same user can ask the OS to decrypt the blob.

use crate::error::{Result, SignerError};
use zeroize::Zeroizing;

const DPAPI_ENTROPY: &[u8] = b"dkg-pqc-signer-dpapi-v1";

#[cfg(windows)]
#[allow(unsafe_code)]
pub fn protect(data: &[u8]) -> Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(data.len())
            .map_err(|_| SignerError::KeyFile("DPAPI input is too large".to_string()))?,
        pbData: data.as_ptr() as *mut u8,
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: DPAPI_ENTROPY.len() as u32,
        pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // SAFETY: input and entropy point to live slices for the duration of the
    // call; output is a valid zeroed DATA_BLOB. DPAPI allocates output.pbData
    // with LocalAlloc on success.
    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            &entropy,
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(SignerError::KeyFile(format!(
            "DPAPI protect failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if output.pbData.is_null() || output.cbData == 0 {
        return Err(SignerError::KeyFile(
            "DPAPI protect returned an empty blob".to_string(),
        ));
    }
    // SAFETY: DPAPI returned cbData initialized bytes at pbData.
    let bytes =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    // SAFETY: the buffer is owned by us until LocalFree and is freed once.
    unsafe {
        LocalFree(output.pbData.cast());
    }
    Ok(bytes)
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub fn unprotect(data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(data.len())
            .map_err(|_| SignerError::KeyFile("DPAPI blob is too large".to_string()))?,
        pbData: data.as_ptr() as *mut u8,
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: DPAPI_ENTROPY.len() as u32,
        pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // SAFETY: input and entropy point to live slices for the duration of the
    // call; output is a valid zeroed DATA_BLOB. DPAPI allocates output.pbData
    // with LocalAlloc on success.
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            &entropy,
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(SignerError::KeyFile(format!(
            "DPAPI unprotect failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if output.pbData.is_null() || output.cbData == 0 {
        return Err(SignerError::KeyFile(
            "DPAPI unprotect returned an empty blob".to_string(),
        ));
    }
    // SAFETY: DPAPI returned cbData initialized bytes at pbData.
    let bytes = Zeroizing::new(
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec(),
    );
    // SAFETY: wipe the DPAPI-owned plaintext buffer before freeing it.
    unsafe {
        std::ptr::write_bytes(output.pbData, 0, output.cbData as usize);
        LocalFree(output.pbData.cast());
    }
    Ok(bytes)
}

#[cfg(not(windows))]
pub fn protect(_data: &[u8]) -> Result<Vec<u8>> {
    Err(SignerError::KeyFile(
        "Windows DPAPI is only available on Windows".to_string(),
    ))
}

#[cfg(not(windows))]
pub fn unprotect(_data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    Err(SignerError::KeyFile(
        "Windows DPAPI is only available on Windows".to_string(),
    ))
}
