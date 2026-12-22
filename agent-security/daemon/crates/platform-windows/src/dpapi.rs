//! Machine-scope DPAPI protection for the device private key.

#![cfg(windows)]

use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    CryptUnprotectData,
};

pub fn protect(plain: &[u8]) -> Result<Vec<u8>, String> {
    crypt(plain, true)
}

pub fn unprotect(blob: &[u8]) -> Result<Vec<u8>, String> {
    crypt(blob, false)
}

fn crypt(input: &[u8], protect: bool) -> Result<Vec<u8>, String> {
    let data_in = CRYPT_INTEGER_BLOB {
        cbData: input.len() as u32,
        pbData: input.as_ptr() as *mut u8,
    };
    let mut data_out = CRYPT_INTEGER_BLOB::default();
    let result = unsafe {
        if protect {
            CryptProtectData(
                &data_in,
                windows::core::PCWSTR::null(),
                None,
                None,
                None,
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        } else {
            CryptUnprotectData(
                &data_in,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        }
    };
    result.map_err(|e| format!("DPAPI failed: {e}"))?;
    if data_out.pbData.is_null() {
        return Err("DPAPI returned an empty buffer".into());
    }
    let out =
        unsafe { std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize) }.to_vec();
    unsafe {
        let _ = LocalFree(Some(HLOCAL(data_out.pbData as *mut _)));
    }
    Ok(out)
}
