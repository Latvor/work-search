use crate::model::*;
#[cfg(windows)]
use crate::windows::*;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::SyncSender,
        Arc,
    },
    thread::JoinHandle,
};
#[derive(Clone, Debug)]
pub struct Change {
    pub root: String,
    pub paths: Vec<PathBuf>,
    pub overflow: bool,
}
pub struct Watch {
    pub lost: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}
impl Watch {
    pub fn alive(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }
    pub fn join(&mut self) {
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
pub fn decode_notifications(bytes: &[u8], root: &std::path::Path) -> Result<Vec<PathBuf>> {
    let mut at = 0;
    let mut paths = Vec::new();
    loop {
        if at + 12 > bytes.len() {
            return Err("truncated watch notification".into());
        }
        let next = u32::from_le_bytes(bytes[at..at + 4].try_into()?) as usize;
        let len = u32::from_le_bytes(bytes[at + 8..at + 12].try_into()?) as usize;
        if len % 2 != 0 || at + 12 + len > bytes.len() {
            return Err("invalid watch name length".into());
        }
        let words: Vec<u16> = bytes[at + 12..at + 12 + len]
            .chunks_exact(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .collect();
        #[cfg(windows)]
        let name = {
            use std::os::windows::ffi::OsStringExt;
            std::ffi::OsString::from_wide(&words)
        };
        #[cfg(not(windows))]
        let name = String::from_utf16_lossy(&words);
        let p = std::path::Path::new(&name);
        if p.is_absolute()
            || p.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir
                        | std::path::Component::Prefix(_)
                        | std::path::Component::RootDir
                )
            })
        {
            return Err("watch path escape".into());
        }
        paths.push(root.join(p));
        if next == 0 {
            break;
        }
        if next < 12 + len || at + next >= bytes.len() {
            return Err("invalid watch offset".into());
        }
        at += next;
    }
    Ok(paths)
}
/// Permitted paths held while the root's channel is full; beyond this bound the
/// watch reports loss and the daemon repairs the root.
pub const CARRY_MAX: usize = 4096;
// Paths that could not be delivered yet, deduplicated and bounded.
struct Carry {
    paths: std::collections::HashSet<PathBuf>,
    max: usize,
}
impl Carry {
    // Returns false when the bound would be exceeded: permitted paths were dropped.
    fn add(&mut self, paths: Vec<PathBuf>) -> bool {
        self.paths.extend(paths);
        if self.paths.len() > self.max {
            #[cfg(all(test, windows))]
            probe::note(|c| c.drops += self.paths.len());
            self.paths.clear();
            return false;
        }
        true
    }
    // Returns false only when the receiver is gone.
    fn flush(&mut self, root: &str, tx: &SyncSender<Change>) -> bool {
        if self.paths.is_empty() {
            return true;
        }
        let change = Change {
            root: root.to_owned(),
            paths: self.paths.drain().collect(),
            overflow: false,
        };
        match tx.try_send(change) {
            Ok(()) => {
                #[cfg(all(test, windows))]
                probe::note(|c| {
                    c.sent += 1;
                    c.retained = 0;
                });
                true
            }
            Err(std::sync::mpsc::TrySendError::Full(change)) => {
                self.paths.extend(change.paths);
                #[cfg(all(test, windows))]
                probe::note(|c| {
                    c.full += 1;
                    c.retained = self.paths.len();
                });
                true
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                #[cfg(all(test, windows))]
                probe::note(|c| c.disconnected += 1);
                false
            }
        }
    }
}
// Each fixture binds only its own producer threads. No receiver is sampled.
#[cfg(all(test, windows))]
pub(crate) mod probe {
    use std::{
        cell::RefCell,
        sync::{Arc, Mutex},
    };

    #[derive(Clone, Copy, Debug, Default)]
    pub struct Counts {
        pub armed: usize,
        pub sent: usize,
        pub full: usize,
        pub retained: usize,
        pub drops: usize,
        pub disconnected: usize,
        pub failed: usize,
        pub empty: usize,
        pub decode: usize,
        pub unavailable: usize,
    }

    pub type Log = Arc<Mutex<Counts>>;
    thread_local! {
        pub static ROOTS: RefCell<Vec<(String, Log)>> = const { RefCell::new(Vec::new()) };
        pub(super) static LOCAL: RefCell<Option<Log>> = const { RefCell::new(None) };
    }

    pub(super) fn note(f: impl FnOnce(&mut Counts)) {
        LOCAL.with_borrow(|log| {
            if let Some(log) = log {
                f(&mut log.lock().unwrap());
            }
        });
    }
}

/// Watch one root. `keep` is the lexical exclusion policy, applied before a batch
/// takes channel capacity so excluded churn cannot cause loss.
pub fn start<F>(root: &Root, tx: SyncSender<Change>, stop: Arc<AtomicBool>, keep: F) -> Result<Watch>
where
    F: Fn(&std::path::Path) -> bool + Send + 'static,
{
    start_with(root, tx, stop, keep, CARRY_MAX)
}
#[cfg(windows)]
pub(crate) fn start_with<F>(
    root: &Root,
    tx: SyncSender<Change>,
    stop: Arc<AtomicBool>,
    keep: F,
    carry_max: usize,
) -> Result<Watch>
where
    F: Fn(&std::path::Path) -> bool + Send + 'static,
{
    let p = wide(&root.path);
    let h = unsafe {
        CreateFileW(
            p.as_ptr(),
            1,
            7,
            std::ptr::null_mut(),
            3,
            0x02000000 | 0x40000000,
            std::ptr::null_mut(),
        )
    };
    if h as isize == -1 {
        return Err(std::io::Error::last_os_error().into());
    }
    let watched_id = match crate::file_identity::handle_identity(h) {
        Ok(id) => id,
        Err(e) => {
            unsafe { CloseHandle(h) };
            return Err(e);
        }
    };
    let event = unsafe { CreateEventW(std::ptr::null_mut(), 0, 0, std::ptr::null()) };
    if event.is_null() {
        unsafe { CloseHandle(h) };
        return Err(std::io::Error::last_os_error().into());
    }
    let handle = h as usize;
    let event_handle = event as usize;
    let root = root.clone();
    let lost = Arc::new(AtomicBool::new(false));
    let signal = lost.clone();
    #[cfg(all(test, windows))]
    let log = probe::ROOTS.with_borrow(|roots| {
        roots.iter().find(|(id, _)| id == &root.id).map(|(_, log)| log.clone())
    });
    let thread = std::thread::spawn(move || {
        #[cfg(all(test, windows))]
        probe::LOCAL.set(log);
        let h = handle as Handle;
        let event = event_handle as Handle;
        let mut buffer = vec![0u32; 8192];
        let mut carry = Carry {
            paths: std::collections::HashSet::new(),
            max: carry_max,
        };
        loop {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            if crate::file_identity::dir_identity(&root.path).ok().as_deref()
                != Some(watched_id.as_str())
            {
                #[cfg(test)]
                probe::note(|c| c.unavailable += 1);
                signal.store(true, Ordering::Relaxed);
                break;
            }
            let mut ov: Overlapped = unsafe { std::mem::zeroed() };
            ov.event = event;
            let ok = unsafe {
                ReadDirectoryChangesW(
                    h,
                    buffer.as_mut_ptr() as *mut _,
                    (buffer.len() * 4) as u32,
                    1,
                    0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x40 | 0x100,
                    std::ptr::null_mut(),
                    &mut ov,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                #[cfg(test)]
                probe::note(|c| c.unavailable += 1);
                signal.store(true, Ordering::Relaxed);
                break;
            }
            #[cfg(all(test, windows))]
            probe::note(|c| c.armed += 1);
            let mut replaced = false;
            let mut ticks = 0u32;
            loop {
                if stop.load(Ordering::Relaxed) {
                    unsafe { CancelIoEx(h, &ov) };
                    break;
                }
                if unsafe { WaitForSingleObject(event, 250) } == 0 {
                    break;
                }
                // Deliver held paths once the daemon drains, even without new notifications.
                if !carry.flush(&root.id, &tx) {
                    signal.store(true, Ordering::Relaxed);
                }
                ticks = ticks.wrapping_add(1);
                if ticks % 2 == 0
                    && crate::file_identity::dir_identity(&root.path).ok().as_deref()
                        != Some(watched_id.as_str())
                {
                    unsafe { CancelIoEx(h, &ov) };
                    signal.store(true, Ordering::Relaxed);
                    #[cfg(all(test, windows))]
                    probe::note(|c| c.unavailable += 1);
                    replaced = true;
                    break;
                }
            }
            let mut n = 0;
            let success = unsafe { GetOverlappedResult(h, &mut ov, &mut n, 1) } != 0;
            if stop.load(Ordering::Relaxed) || replaced {
                break;
            }
            let bytes =
                unsafe { std::slice::from_raw_parts(buffer.as_ptr() as *const u8, n as usize) };
            let paths = if success && n > 0 {
                decode_notifications(bytes, &root.path).ok()
            } else {
                None
            };
            match paths {
                // Kernel buffer overflow or undecodable batch: names were lost.
                None => {
                    #[cfg(all(test, windows))]
                    probe::note(|c| {
                        if !success {
                            c.failed += 1;
                        } else if n == 0 {
                            c.empty += 1;
                        } else {
                            c.decode += 1;
                        }
                    });
                    carry.paths.clear();
                    signal.store(true, Ordering::Relaxed);
                }
                Some(mut paths) => {
                    paths.retain(|p| keep(p));
                    if !carry.add(paths) || !carry.flush(&root.id, &tx) {
                        signal.store(true, Ordering::Relaxed);
                    }
                }
            }
        }
        unsafe {
            CancelIoEx(h, std::ptr::null());
            CloseHandle(event);
            CloseHandle(h)
        };
    });
    Ok(Watch {
        lost,
        thread: Some(thread),
    })
}
#[cfg(not(windows))]
pub(crate) fn start_with<F>(
    _root: &Root,
    _tx: SyncSender<Change>,
    _stop: Arc<AtomicBool>,
    _keep: F,
    _carry_max: usize,
) -> Result<Watch>
where
    F: Fn(&std::path::Path) -> bool + Send + 'static,
{
    Err("ReadDirectoryChangesW requires Windows; no polling fallback".into())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    #[test]
    fn real_watch_notifies_and_cancels_without_handle_thread() {
        let path = test_dir("watch");
        let root = Root {
            id: "r".into(),
            path: path.clone(),
        };
        let (tx, rx) = std::sync::mpsc::sync_channel(64);
        let stop = Arc::new(AtomicBool::new(false));
        let mut watch = start(&root, tx, stop.clone(), |_| true).unwrap();
        // Arm the overlapped operation before creating a source. Repeated writes avoid a startup-race false failure.
        let p = path.join("changed.md");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let mut found = false;
        while std::time::Instant::now() < deadline {
            std::fs::write(&p, "owned test body").unwrap();
            if let Ok(change) = rx.recv_timeout(std::time::Duration::from_millis(100)) {
                if change.paths.iter().any(|v| v == &p) {
                    found = true;
                    break;
                }
            }
        }
        stop.store(true, Ordering::Relaxed);
        watch.join();
        assert!(found);
        assert!(!watch.alive());
        // Rename/remove are represented by old/new names; no watch handle survives join.
        std::fs::rename(&p, path.join("renamed.md")).unwrap();
    }
    #[test]
    fn rename_notifications_and_bad_buffer() {
        let name: Vec<u8> = "renamed.md"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let mut b = Vec::new();
        b.extend(0u32.to_le_bytes());
        b.extend(5u32.to_le_bytes());
        b.extend((name.len() as u32).to_le_bytes());
        b.extend(name);
        assert_eq!(
            decode_notifications(&b, std::path::Path::new(concat!("D", ":/docs"))).unwrap(),
            vec![PathBuf::from(concat!("D", ":/docs/renamed.md"))]
        );
        assert!(decode_notifications(&b[..10], std::path::Path::new(concat!("D", ":/docs"))).is_err());
    }
    #[test]
    fn decode_notifications_preserves_siblings_around_unpaired_surrogate() {
        let mut bad_name: Vec<u8> = Vec::new();
        for unit in [b'b' as u16, 0xD800u16, b'.' as u16, b'm' as u16, b'd' as u16] {
            bad_name.extend(unit.to_le_bytes());
        }
        let next_offset = ((12 + bad_name.len() + 3) / 4) * 4;
        let mut buf = Vec::new();
        buf.extend((next_offset as u32).to_le_bytes());
        buf.extend(1u32.to_le_bytes());
        buf.extend((bad_name.len() as u32).to_le_bytes());
        buf.extend(&bad_name);
        buf.resize(next_offset, 0);

        let good_name: Vec<u8> = "good.md"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        buf.extend(0u32.to_le_bytes());
        buf.extend(1u32.to_le_bytes());
        buf.extend((good_name.len() as u32).to_le_bytes());
        buf.extend(&good_name);

        let paths = decode_notifications(&buf, std::path::Path::new(concat!("D", ":/docs"))).unwrap();
        assert_eq!(paths.len(), 2);
        assert_eq!(paths[1], PathBuf::from(concat!("D", ":/docs/good.md")));
        #[cfg(windows)]
        assert!(paths[0].to_str().is_none());
    }
    #[cfg(windows)]
    #[test]
    fn real_watch_detects_root_directory_replacement_by_identity() {
        let parent = test_dir("watch-replace");
        let active = parent.join("active");
        let moved = parent.join("moved");
        std::fs::create_dir(&active).unwrap();
        let root = Root {
            id: "r".into(),
            path: active.clone(),
        };
        let (tx, _rx) = std::sync::mpsc::sync_channel(16);
        let stop = Arc::new(AtomicBool::new(false));
        let mut watch = start(&root, tx, stop.clone(), |_| true).unwrap();
        assert!(watch.alive());

        std::fs::rename(&active, &moved).unwrap();
        std::fs::create_dir(&active).unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
        while std::time::Instant::now() < deadline && watch.alive() {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(watch.lost.load(Ordering::Relaxed));
        assert!(!watch.alive());
        stop.store(true, Ordering::Relaxed);
        watch.join();
    }
    #[cfg(windows)]
    #[test]
    fn excluded_churn_takes_no_capacity_and_dropped_permitted_paths_still_signal_loss() {
        use std::{sync::mpsc::TryRecvError, time::{Duration, Instant}};
        let path = test_dir("watch-excluded-churn");
        let root = Root {
            id: "r".into(),
            path: path.clone(),
        };
        // One slot and a small carry bound make saturation deterministic without draining.
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let stop = Arc::new(AtomicBool::new(false));
        let mut watch = start_with(
            &root,
            tx,
            stop.clone(),
            |p| !crate::path_spelling::excluded(p),
            8,
        )
        .unwrap();
        // Prime: writes before the first read is armed are not reported at all.
        let prime = path.join("prime.md");
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut armed = false;
        while Instant::now() < deadline && !armed {
            std::fs::write(&prime, "prime").unwrap();
            armed = rx.recv_timeout(Duration::from_millis(100)).is_ok();
        }
        assert!(armed);
        std::thread::sleep(Duration::from_millis(300));
        while rx.try_recv().is_ok() {}
        let excluded = path.join("target");
        std::fs::create_dir(&excluded).unwrap();
        for i in 0..60 {
            std::fs::write(excluded.join(format!("x{i}.md")), "excluded churn").unwrap();
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(600));
        assert!(!watch.lost.load(Ordering::Relaxed), "excluded churn must not signal loss");
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)), "excluded churn took capacity");
        // A permitted change is still delivered.
        let visible = path.join("visible.md");
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut delivered = false;
        while Instant::now() < deadline && !delivered {
            std::fs::write(&visible, "permitted body").unwrap();
            if let Ok(change) = rx.recv_timeout(Duration::from_millis(100)) {
                assert!(change.paths.iter().all(|p| !crate::path_spelling::excluded(p)));
                delivered = change.paths.contains(&visible);
            }
        }
        assert!(delivered);
        while rx.try_recv().is_ok() {}
        assert!(!watch.lost.load(Ordering::Relaxed));
        // Undrained permitted churn beyond the slot and carry bound is real loss.
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut i = 0;
        while Instant::now() < deadline && !watch.lost.load(Ordering::Relaxed) {
            std::fs::write(path.join(format!("p{i}.md")), "permitted churn").unwrap();
            i += 1;
            std::thread::sleep(Duration::from_millis(15));
        }
        assert!(watch.lost.load(Ordering::Relaxed), "dropped permitted paths must signal loss");
        stop.store(true, Ordering::Relaxed);
        watch.join();
        drop(rx);
        let _ = std::fs::remove_dir_all(&path);
    }
}
