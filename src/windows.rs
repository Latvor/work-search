use crate::model::*;
#[cfg(not(windows))]
use std::fs::File;
use std::path::Path;
#[cfg(windows)]
mod win {
    use super::*;
    use std::{ffi::c_void, os::windows::ffi::OsStrExt};
    pub type Handle = *mut c_void;
    #[repr(C)]
    pub struct Overlapped {
        pub internal: usize,
        pub internal_high: usize,
        pub offset: u32,
        pub offset_high: u32,
        pub event: Handle,
    }
    #[link(name = "kernel32")]
    extern "system" {
        pub fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: Handle,
            creation: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
        pub fn CloseHandle(handle: Handle) -> i32;
        pub fn CreateEventW(
            security: Handle,
            manual: i32,
            initial: i32,
            name: *const u16,
        ) -> Handle;
        pub fn ReadDirectoryChangesW(
            handle: Handle,
            buffer: *mut c_void,
            size: u32,
            subtree: i32,
            filter: u32,
            returned: *mut u32,
            overlapped: *mut Overlapped,
            completion: Handle,
        ) -> i32;
        pub fn WaitForSingleObject(handle: Handle, ms: u32) -> u32;
        pub fn GetOverlappedResult(
            handle: Handle,
            overlapped: *mut Overlapped,
            bytes: *mut u32,
            wait: i32,
        ) -> i32;
        pub fn CancelIoEx(handle: Handle, overlapped: *const Overlapped) -> i32;
        fn GetCurrentProcess() -> Handle;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    }
    pub fn process_alive(pid: u32) -> Result<bool> {
        if pid == 0 {
            return Err("invalid state PID".into());
        }
        let handle = unsafe { OpenProcess(0x00100000, 0, pid) }; // SYNCHRONIZE
        if handle.is_null() {
            let error = std::io::Error::last_os_error();
            // Only ERROR_INVALID_PARAMETER proves there is no such process.
            return if error.raw_os_error() == Some(87) {
                Ok(false)
            } else {
                Err(error.into())
            };
        }
        let result = unsafe { WaitForSingleObject(handle, 0) };
        unsafe { CloseHandle(handle) };
        match result {
            0 => Ok(false),
            258 => Ok(true),
            _ => Err(std::io::Error::last_os_error().into()),
        }
    }
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(algorithm: Handle, buffer: *mut u8, size: u32, flags: u32) -> i32;
    }
    #[link(name = "psapi")]
    extern "system" {
        fn GetProcessMemoryInfo(process: Handle, info: *mut MemoryCounters, size: u32) -> i32;
    }
    #[repr(C)]
    struct MemoryCounters {
        cb: u32,
        faults: u32,
        peak: usize,
        working: usize,
        peak_paged: usize,
        paged: usize,
        peak_nonpaged: usize,
        nonpaged: usize,
        pagefile: usize,
        peak_pagefile: usize,
        private: usize,
    }
    pub fn wide(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(Some(0)).collect()
    }
    pub fn capability() -> Result<String> {
        let mut b = [0u8; 32];
        if unsafe { BCryptGenRandom(std::ptr::null_mut(), b.as_mut_ptr(), 32, 2) } < 0 {
            return Err("OS random failed".into());
        }
        Ok(b.iter().map(|v| format!("{v:02x}")).collect())
    }
    pub fn memory() -> u64 {
        let mut m: MemoryCounters = unsafe { std::mem::zeroed() };
        m.cb = std::mem::size_of_val(&m) as u32;
        if unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut m, m.cb) } == 0 {
            u64::MAX
        } else {
            (m.private.max(m.working)) as u64
        }
    }
}
#[cfg(windows)]
pub use win::*;
#[cfg(not(windows))]
pub fn capability() -> Result<String> {
    use std::io::Read;
    let mut b = [0u8; 32];
    File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b.iter().map(|v| format!("{v:02x}")).collect())
}
#[cfg(not(windows))]
pub fn memory() -> u64 {
    0
}
#[cfg(not(windows))]
pub fn process_alive(_pid: u32) -> Result<bool> {
    Err("state takeover requires Windows process identity check".into())
}
