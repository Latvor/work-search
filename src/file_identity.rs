//! Physical identity and resolved spelling for opened files.
use crate::model::Result;
use std::{
    fs::File,
    path::{Path, PathBuf},
};

#[cfg(windows)]
mod win {
    use super::*;
    use std::{
        ffi::{c_void, OsString},
        os::windows::{ffi::OsStringExt, io::AsRawHandle},
    };

    #[repr(C)]
    struct FileInfo {
        attributes: u32,
        creation: [u32; 2],
        access: [u32; 2],
        write: [u32; 2],
        volume: u32,
        size_high: u32,
        size_low: u32,
        links: u32,
        index_high: u32,
        index_low: u32,
    }

    #[repr(C)]
    struct FileIdInfo {
        volume_serial_number: u64,
        file_id: [u8; 16],
    }

    const FILE_ID_INFO_CLASS: u32 = 18;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFinalPathNameByHandleW(
            handle: *mut c_void,
            buffer: *mut u16,
            size: u32,
            flags: u32,
        ) -> u32;
        fn GetFileInformationByHandle(handle: *mut c_void, info: *mut FileInfo) -> i32;
        fn GetFileInformationByHandleEx(
            handle: *mut c_void,
            class: u32,
            info: *mut c_void,
            buffer_size: u32,
        ) -> i32;
    }

    pub fn opened_path(f: &File, _p: &Path) -> Result<PathBuf> {
        let mut buf = vec![0u16; 32768];
        let n = unsafe {
            GetFinalPathNameByHandleW(f.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, 0)
        };
        if n == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if n as usize >= buf.len() {
            return Err("resolved handle path exceeds buffer bound".into());
        }
        Ok(PathBuf::from(OsString::from_wide(&buf[..n as usize])))
    }
    pub fn handle_identity(handle: *mut c_void) -> Result<String> {
        let mut wide_info: FileIdInfo = unsafe { std::mem::zeroed() };
        let ok_wide = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FILE_ID_INFO_CLASS,
                (&mut wide_info as *mut FileIdInfo).cast::<c_void>(),
                std::mem::size_of::<FileIdInfo>() as u32,
            )
        };
        if ok_wide != 0 {
            let id = u128::from_le_bytes(wide_info.file_id);
            return Ok(format!("id128:{:016x}:{:032x}", wide_info.volume_serial_number, id));
        }
        let mut i: FileInfo = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(handle, &mut i) } == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(format!("id64:{}:{}:{}", i.volume, i.index_high, i.index_low))
    }
    pub fn identity(f: &File) -> Result<String> {
        handle_identity(f.as_raw_handle())
    }
    pub fn dir_identity(p: &Path) -> Result<String> {
        let wide = crate::windows::wide(p);
        let handle = unsafe {
            crate::windows::CreateFileW(
                wide.as_ptr(),
                0,
                7,
                std::ptr::null_mut(),
                3,
                0x02000000,
                std::ptr::null_mut(),
            )
        };
        if handle as isize == -1 {
            return Err(std::io::Error::last_os_error().into());
        }
        let id = handle_identity(handle);
        unsafe { crate::windows::CloseHandle(handle) };
        id
    }
}
#[cfg(windows)]
pub use win::{dir_identity, handle_identity, identity, opened_path};

#[cfg(not(windows))]
pub fn opened_path(_f: &File, p: &Path) -> Result<PathBuf> {
    Ok(std::fs::canonicalize(p)?)
}
#[cfg(not(windows))]
pub fn identity(f: &File) -> Result<String> {
    use std::os::unix::fs::MetadataExt;
    let m = f.metadata()?;
    Ok(format!("{}:{}", m.dev(), m.ino()))
}
#[cfg(not(windows))]
pub fn dir_identity(p: &Path) -> Result<String> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(p)?;
    Ok(format!("{}:{}", m.dev(), m.ino()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::test_dir;

    #[test]
    fn hardlink_shares_128bit_identity_and_distinct_file_differs() {
        let dir = test_dir("fid-width");
        let a = dir.join("a.md");
        let b = dir.join("b.md");
        let c = dir.join("c.md");
        std::fs::write(&a, "alpha").unwrap();
        std::fs::hard_link(&a, &b).unwrap();
        std::fs::write(&c, "alpha").unwrap();

        let id_a = identity(&File::open(&a).unwrap()).unwrap();
        let id_b = identity(&File::open(&b).unwrap()).unwrap();
        let id_c = identity(&File::open(&c).unwrap()).unwrap();
        assert_eq!(id_a, id_b, "hardlinked files must share physical identity");
        assert_ne!(id_a, id_c, "distinct files must have distinct physical identity");
        #[cfg(windows)]
        assert!(
            id_a.starts_with("id128:") || id_a.starts_with("id64:"),
            "unexpected windows identity format: {id_a}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
