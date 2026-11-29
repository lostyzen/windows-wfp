//! Conversion between file paths and WFP application IDs (`FWP_BYTE_BLOB`)

use crate::errors::{WfpError, WfpResult};
use std::ffi::{c_void, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr;
use windows::core::PCWSTR;
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmFreeMemory0, FwpmGetAppIdFromFileName0, FWP_BYTE_BLOB,
};

/// Owned blob returned by `FwpmGetAppIdFromFileName0`, freed on drop
pub(crate) struct AppId(pub(crate) *mut FWP_BYTE_BLOB);

impl AppId {
    /// Resolve a DOS path to the NT kernel path WFP matches against
    pub(crate) fn from_path(path: &Path) -> WfpResult<Self> {
        let path_wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut blob: *mut FWP_BYTE_BLOB = ptr::null_mut();
        let result = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(path_wide.as_ptr()), &mut blob) };

        if result != ERROR_SUCCESS.0 {
            return Err(lookup_error(path, result));
        }
        if blob.is_null() {
            return Err(WfpError::AppPathNotFound(path.display().to_string()));
        }
        Ok(Self(blob))
    }
}

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;

/// Map a failure code of `FwpmGetAppIdFromFileName0`
///
/// Only "file or path not found" means the application is missing. Any other code (access
/// denied, BFE not running, ...) goes through the central error mapping so callers can tell
/// the difference.
fn lookup_error(path: &Path, code: u32) -> WfpError {
    match code {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => {
            WfpError::AppPathNotFound(path.display().to_string())
        }
        _ => WfpError::check("FwpmGetAppIdFromFileName0", code)
            .err()
            .unwrap_or_else(|| WfpError::AppPathNotFound(path.display().to_string())),
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        unsafe { FwpmFreeMemory0(&mut self.0 as *mut *mut FWP_BYTE_BLOB as *mut *mut c_void) };
    }
}

/// Decode an application ID blob (UTF-16 NT path) without reading past `blob.size`
///
/// # Safety
///
/// `blob.data` must be null or point to at least `blob.size` readable bytes.
pub(crate) unsafe fn app_id_to_path(blob: &FWP_BYTE_BLOB) -> Option<PathBuf> {
    // UTF-16 data always has an even byte size; an odd size is malformed and must not be
    // decoded as a silently truncated path
    if blob.data.is_null() || blob.size < 2 || blob.size % 2 != 0 {
        return None;
    }

    let len = blob.size as usize / 2;
    let mut wide = vec![0u16; len];
    // Byte copy: the blob data has no alignment guarantee for u16
    ptr::copy_nonoverlapping(blob.data, wide.as_mut_ptr() as *mut u8, len * 2);

    let end = wide.iter().position(|&c| c == 0).unwrap_or(len);
    if end == 0 {
        return None;
    }
    Some(PathBuf::from(OsString::from_wide(&wide[..end])))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob_of(bytes: &mut [u8]) -> FWP_BYTE_BLOB {
        FWP_BYTE_BLOB {
            size: bytes.len() as u32,
            data: bytes.as_mut_ptr(),
        }
    }

    fn utf16_bytes(s: &str, terminate: bool) -> Vec<u8> {
        let mut units: Vec<u16> = s.encode_utf16().collect();
        if terminate {
            units.push(0);
        }
        units.iter().flat_map(|u| u.to_le_bytes()).collect()
    }

    #[test]
    fn test_null_terminated_path() {
        let mut bytes = utf16_bytes(r"\device\harddiskvolume1\app.exe", true);
        let path = unsafe { app_id_to_path(&blob_of(&mut bytes)) };
        assert_eq!(
            path,
            Some(PathBuf::from(r"\device\harddiskvolume1\app.exe"))
        );
    }

    #[test]
    fn test_unterminated_path_is_bounded_by_size() {
        let mut bytes = utf16_bytes(r"\device\x.exe", false);
        let path = unsafe { app_id_to_path(&blob_of(&mut bytes)) };
        assert_eq!(path, Some(PathBuf::from(r"\device\x.exe")));
    }

    #[test]
    fn test_unaligned_data() {
        let mut bytes = vec![0u8];
        bytes.extend(utf16_bytes("abc", true));
        let blob = FWP_BYTE_BLOB {
            size: (bytes.len() - 1) as u32,
            data: unsafe { bytes.as_mut_ptr().add(1) },
        };
        assert_eq!(unsafe { app_id_to_path(&blob) }, Some(PathBuf::from("abc")));
    }

    #[test]
    fn test_empty_or_null_blob() {
        let null = FWP_BYTE_BLOB {
            size: 10,
            data: ptr::null_mut(),
        };
        assert_eq!(unsafe { app_id_to_path(&null) }, None);

        let mut only_nul = vec![0u8, 0u8];
        assert_eq!(unsafe { app_id_to_path(&blob_of(&mut only_nul)) }, None);

        let mut odd = vec![b'a'];
        assert_eq!(unsafe { app_id_to_path(&blob_of(&mut odd)) }, None);
    }

    #[test]
    fn test_odd_sized_blob_is_rejected() {
        // "ab" in UTF-16 plus a stray trailing byte: must not decode as a truncated path
        let mut bytes = utf16_bytes("ab", false);
        bytes.push(0x41);
        assert_eq!(bytes.len() % 2, 1);
        assert_eq!(unsafe { app_id_to_path(&blob_of(&mut bytes)) }, None);
    }

    #[test]
    fn test_lookup_error_mapping() {
        let path = Path::new(r"C:\missing.exe");
        assert!(matches!(
            lookup_error(path, ERROR_FILE_NOT_FOUND),
            WfpError::AppPathNotFound(_)
        ));
        assert!(matches!(
            lookup_error(path, ERROR_PATH_NOT_FOUND),
            WfpError::AppPathNotFound(_)
        ));
        // Access denied must not be reported as "path not found"
        assert!(matches!(
            lookup_error(path, 5),
            WfpError::InsufficientPermissions
        ));
        assert!(matches!(
            lookup_error(path, 1062),
            WfpError::ServiceNotAvailable
        ));
        assert!(matches!(
            lookup_error(path, 0x8032_0009),
            WfpError::Api {
                code: 0x8032_0009,
                ..
            }
        ));
    }
}
