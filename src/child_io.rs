//! Headless child commands, bounded output and collection admission.
use crate::model::*;
use std::{
    io::Read,
    path::Path,
    process::{Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

#[cfg(test)]
thread_local! { pub(crate) static COMMANDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
fn system_executable(program: &str) -> Result<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }
    let mut path = [0u16; 260];
    let len = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
    if len == 0 || len >= path.len() {
        return Err("cannot resolve Windows system directory".into());
    }
    Ok(std::path::PathBuf::from(std::ffi::OsString::from_wide(&path[..len])).join(program))
}

#[cfg(windows)]
pub fn system_command(program: &str) -> Result<Command> {
    Ok(command(&system_executable(program)?))
}

pub fn command(program: &Path) -> Command {
    #[cfg(test)]
    COMMANDS.with(|n| n.set(n.get() + 1));
    #[cfg(windows)]
    {
        if program
            .extension()
            .is_some_and(|v| v.eq_ignore_ascii_case("cmd") || v.eq_ignore_ascii_case("bat"))
        {
            let shell = system_executable("cmd.exe").unwrap_or_default();
            let mut c = Command::new(shell);
            c.creation_flags(CREATE_NO_WINDOW)
                .arg("/D")
                .arg("/C")
                .arg(program);
            return c;
        }
    }
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}
pub fn output_bounded(
    cmd: &mut Command,
    cap: u64,
    timeout: Duration,
    stopped: &dyn Fn() -> bool,
) -> Result<Vec<u8>> {
    if stopped() {
        return Err("subprocess stopped".into());
    }
    let started = Instant::now();
    let (mut child, job) = spawn_job(
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null()),
    )?;
    let out = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        let _ = tx.send(bounded_read(out, cap));
    });
    let result = (|| -> Result<Vec<u8>> {
        let mut output = None;
        loop {
            if stopped() {
                return Err("subprocess stopped".into());
            }
            let remaining = timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err("subprocess timed out".into());
            }
            let poll = remaining.min(Duration::from_millis(50));
            if output.is_some() {
                if let Some(status) = child.try_wait()? {
                    return if status.success() {
                        Ok(output.take().unwrap())
                    } else {
                        Err("subprocess failed (stderr intentionally suppressed)".into())
                    };
                }
                std::thread::sleep(poll);
            } else {
                match rx.recv_timeout(poll) {
                    Ok(result) => output = Some(result?),
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        return Err("subprocess output lost".into());
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
            }
        }
    })();
    if result.is_err() {
        job.terminate();
        let _ = child.kill();
        let _ = child.wait();
    }
    drop(job);
    let _ = reader.join();
    result
}
pub fn metric_mean(bytes: &[u8], name: &str, now: u64) -> Result<f64> {
    let v: serde_json::Value = serde_json::from_slice(bytes)?;
    let series = v
        .as_array()
        .and_then(|a| a.iter().find(|s| s["series"] == name))
        .ok_or("metric series missing")?;
    let points = series["points"].as_array().ok_or("metric points missing")?;
    let mut sum = 0.;
    let mut n = 0;
    let mut newest = 0;
    for point in points {
        let arr = point.as_array().ok_or("bad metric point")?;
        let timestamp = arr
            .first()
            .and_then(|v| v.as_u64())
            .ok_or("bad metric timestamp")?;
        if timestamp <= now + 30 && timestamp >= now.saturating_sub(300) {
            let value = match arr.len() {
                2 => {
                    let v = arr[1].as_f64().ok_or("bad metric value")?;
                    if !v.is_finite() || v < 0. {
                        return Err("invalid metric".into());
                    }
                    v
                }
                4 => {
                    let min_v = arr[1].as_f64().ok_or("bad metric min")?;
                    let mean_v = arr[2].as_f64().ok_or("bad metric mean")?;
                    let max_v = arr[3].as_f64().ok_or("bad metric max")?;
                    if !min_v.is_finite()
                        || !mean_v.is_finite()
                        || !max_v.is_finite()
                        || min_v < 0.
                        || mean_v < 0.
                        || max_v < 0.
                    {
                        return Err("invalid metric".into());
                    }
                    mean_v
                }
                _ => return Err("unexpected metric point arity".into()),
            };
            sum += value;
            n += 1;
            newest = newest.max(timestamp);
        }
    }
    if n < 4 || now.saturating_sub(newest) > 120 {
        return Err("five-minute metrics incomplete/stale".into());
    }
    Ok(sum / n as f64)
}
#[derive(Debug)]
pub struct ClassifiedError {
    pub class: FailureClass,
    pub message: String,
}

impl ClassifiedError {
    pub fn deferred(message: impl Into<String>) -> Box<dyn std::error::Error + Send + Sync> {
        Box::new(Self {
            class: FailureClass::Deferred,
            message: message.into(),
        })
    }

    pub fn transient(message: impl Into<String>) -> Box<dyn std::error::Error + Send + Sync> {
        Box::new(Self {
            class: FailureClass::Transient,
            message: message.into(),
        })
    }
}

impl std::fmt::Display for ClassifiedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ClassifiedError {}

pub fn failure_class(err: &(dyn std::error::Error + 'static)) -> FailureClass {
    if let Some(classified) = err.downcast_ref::<ClassifiedError>() {
        return classified.class;
    }
    FailureClass::Permanent
}

pub fn volume_letter(path: &Path) -> Result<char> {
    let cleaned = crate::path_spelling::cli_path(path);
    let bytes = cleaned.as_bytes();
    if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'/')
    {
        return Ok((bytes[0] as char).to_ascii_uppercase());
    }
    Err("root volume drive letter required for admission".into())
}

pub fn volume_admission(root_path: &Path, full: bool) -> Result<(String, String, String)> {
    let vol = volume_letter(root_path)?;
    let busy = format!("host.disk.{vol}.busy_pct");
    let queue = format!("host.disk.{vol}.queue");
    let uses = format!(
        "disk:{},cpu={}",
        vol.to_ascii_lowercase(),
        if full { 25 } else { 10 }
    );
    Ok((busy, queue, uses))
}

pub fn gate(c: &Config, root_id: &str, stopped: &dyn Fn() -> bool) -> Result<String> {
    let root = c
        .roots
        .iter()
        .find(|r| r.id == root_id)
        .ok_or("unknown root")?;
    let vol = volume_letter(&root.path)?;
    let (busy_series, queue_series, _) = volume_admission(&root.path, false)?;
    let mut means = Vec::new();
    for name in [busy_series.as_str(), queue_series.as_str()] {
        let b = output_bounded(
            command(&c.metrics)
                .current_dir(&c.runtime)
                .args(["series", name, "--since", "15m", "--json"]),
            256 * 1024,
            Duration::from_secs(15),
            stopped,
        )
        .map_err(|e| ClassifiedError::deferred(e.to_string()))?;
        means.push(
            metric_mean(&b, name, now_ms() / 1000)
                .map_err(|e| ClassifiedError::deferred(e.to_string()))?,
        );
    }
    if means[0] > 50. || means[1] > 2. {
        return Err(ClassifiedError::deferred(format!(
            "gate busy: {vol} five-minute mean busy={} queue={}",
            means[0], means[1]
        )));
    }
    Ok(format!("clear: {vol} busy={} queue={}", means[0], means[1]))
}

pub fn bounded_read<R: Read>(reader: R, cap: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    reader.take(cap + 1).read_to_end(&mut out)?;
    if out.len() as u64 > cap {
        return Err("read byte cap exceeded".into());
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Usage {
    pub read_bytes: u64,
    pub cpu_seconds: f64,
    pub peak_commit_bytes: u64,
}

#[cfg(windows)]
mod job {
    use super::{CommandExt, Result, Usage, CREATE_NO_WINDOW};
    use std::{ffi::c_void, os::windows::io::AsRawHandle};

    type Handle = *mut c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn CloseHandle(handle: Handle) -> i32;
        fn QueryInformationJobObject(
            handle: Handle,
            class: i32,
            info: *mut c_void,
            size: u32,
            returned: *mut u32,
        ) -> i32;
        fn CreateJobObjectW(security: Handle, name: *const u16) -> Handle;
        fn SetInformationJobObject(
            handle: Handle,
            class: i32,
            info: *const c_void,
            size: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn TerminateJobObject(job: Handle, code: u32) -> i32;
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtResumeProcess(process: Handle) -> i32;
    }
    pub fn spawn_job(cmd: &mut std::process::Command) -> Result<(std::process::Child, Job)> {
        const CREATE_SUSPENDED: u32 = 0x0000_0004;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED);
        let mut child = cmd.spawn()?;
        let job = match Job::attach(&child) {
            Ok(j) => j,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        };
        if unsafe { NtResumeProcess(child.as_raw_handle()) } != 0 {
            job.terminate();
            let _ = child.wait();
            return Err("cannot resume attached process".into());
        }
        Ok((child, job))
    }
    // Closing a job kills its complete child process tree, including the shell, scheduler and Python children.
    pub struct Job(Handle);
    unsafe impl Send for Job {}
    impl Job {
        pub fn usage(&self) -> Result<Usage> {
            #[repr(C)]
            struct Account {
                user: i64,
                kernel: i64,
                period_user: i64,
                period_kernel: i64,
                faults: u32,
                total: u32,
                active: u32,
                terminated: u32,
            }
            #[repr(C)]
            struct JobIo {
                account: Account,
                io: [u64; 6],
            }
            #[repr(C)]
            struct Basic {
                process_time: i64,
                job_time: i64,
                flags: u32,
                min: usize,
                max: usize,
                active: u32,
                affinity: usize,
                priority: u32,
                scheduling: u32,
            }
            #[repr(C)]
            struct Limits {
                basic: Basic,
                io: [u64; 6],
                process_memory: usize,
                job_memory: usize,
                peak_process: usize,
                peak_job: usize,
            }
            let mut a: JobIo = unsafe { std::mem::zeroed() };
            let mut m: Limits = unsafe { std::mem::zeroed() };
            if unsafe {
                QueryInformationJobObject(
                    self.0,
                    8,
                    &mut a as *mut _ as *mut c_void,
                    std::mem::size_of_val(&a) as u32,
                    std::ptr::null_mut(),
                )
            } == 0
                || unsafe {
                    QueryInformationJobObject(
                        self.0,
                        9,
                        &mut m as *mut _ as *mut c_void,
                        std::mem::size_of_val(&m) as u32,
                        std::ptr::null_mut(),
                    )
                } == 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(Usage {
                read_bytes: a.io[3],
                cpu_seconds: (a.account.user + a.account.kernel) as f64 / 10_000_000.,
                peak_commit_bytes: m.peak_job as u64,
            })
        }
        pub fn attach(child: &std::process::Child) -> Result<Self> {
            let h = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
            if h.is_null() {
                return Err(std::io::Error::last_os_error().into());
            }
            // JOBOBJECT_EXTENDED_LIMIT_INFORMATION: basic limits are followed by six u64 IO counters and four SIZE_T limits.
            #[repr(C)]
            struct Basic {
                process_time: i64,
                job_time: i64,
                flags: u32,
                min: usize,
                max: usize,
                active: u32,
                affinity: usize,
                priority: u32,
                scheduling: u32,
            }
            #[repr(C)]
            struct Limits {
                basic: Basic,
                io: [u64; 6],
                process_memory: usize,
                job_memory: usize,
                peak_process: usize,
                peak_job: usize,
            }
            let mut limits: Limits = unsafe { std::mem::zeroed() };
            limits.basic.flags = 0x2000;
            if unsafe {
                SetInformationJobObject(
                    h,
                    9,
                    &limits as *const _ as *const c_void,
                    std::mem::size_of_val(&limits) as u32,
                )
            } == 0
                || unsafe { AssignProcessToJobObject(h, child.as_raw_handle()) } == 0
            {
                unsafe { CloseHandle(h) };
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(Self(h))
        }
        pub fn terminate(&self) {
            unsafe { TerminateJobObject(self.0, 1) };
        }
    }
    impl Drop for Job {
        fn drop(&mut self) {
            self.terminate();
            unsafe { CloseHandle(self.0) };
        }
    }
}

#[cfg(windows)]
pub use job::spawn_job;

#[cfg(not(windows))]
pub struct Job;
#[cfg(not(windows))]
pub fn spawn_job(cmd: &mut std::process::Command) -> Result<(std::process::Child, Job)> {
    Ok((cmd.spawn()?, Job))
}
#[cfg(not(windows))]
impl Job {
    pub fn usage(&self) -> Result<Usage> {
        Err("process accounting requires Windows".into())
    }
    pub fn terminate(&self) {}
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn python(script: &str) -> Command {
        let executable =
            std::env::var_os("WORK_SEARCH_TEST_PYTHON").expect("configure test Python");
        let mut cmd = command(Path::new(&executable));
        cmd.args(["-I", "-S", "-c", script]);
        cmd
    }

    #[test]
    fn output_reader_and_child_exit_share_a_deadline() {
        for script in [
            "import time; time.sleep(30)",
            "import os, time; os.close(1); time.sleep(30)",
        ] {
            let started = Instant::now();
            let error = output_bounded(
                &mut python(script),
                1024,
                Duration::from_millis(500),
                &|| false,
            )
            .unwrap_err();
            assert_eq!(error.to_string(), "subprocess timed out");
            assert!(started.elapsed() < Duration::from_secs(20));
        }
    }

    #[test]
    fn cancelled_output_wait_ends_before_the_deadline() {
        let started = Instant::now();
        let error = output_bounded(
            &mut python("import time; time.sleep(30)"),
            1024,
            Duration::from_secs(15),
            &|| started.elapsed() >= Duration::from_millis(200),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "subprocess stopped");
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn output_command_reads_eof_on_stdin() {
        let output = output_bounded(
            &mut python("import sys; assert not sys.stdin.buffer.read(); print('ready')"),
            1024,
            Duration::from_secs(5),
            &|| false,
        )
        .unwrap();
        assert_eq!(String::from_utf8(output).unwrap().trim(), "ready");
    }

    #[test]
    fn metric_mean_distinguishes_scalar_and_aggregate_point_arities() {
        let scalar = br#"[{"series":"host.disk.C.busy_pct","points":[[900,10.0],[910,20.0],[920,30.0],[930,40.0]]}]"#;
        assert_eq!(metric_mean(scalar, "host.disk.C.busy_pct", 950).unwrap(), 25.0);

        // 4-element aggregate points [t, min, mean, max] must average mean (index 2), never min (index 1).
        let aggregate = br#"[{"series":"host.disk.C.busy_pct","points":[[900,10.0,60.0,90.0],[910,12.0,64.0,92.0],[920,14.0,68.0,94.0],[930,16.0,72.0,96.0]]}]"#;
        assert_eq!(metric_mean(aggregate, "host.disk.C.busy_pct", 950).unwrap(), 66.0);

        // Unexpected arities or negative fields must fail closed.
        let arity3 = br#"[{"series":"host.disk.C.busy_pct","points":[[900,10.0,60.0],[910,10.0,60.0],[920,10.0,60.0],[930,10.0,60.0]]}]"#;
        assert!(metric_mean(arity3, "host.disk.C.busy_pct", 950).is_err());

        let neg_min = br#"[{"series":"host.disk.C.busy_pct","points":[[900,-1.0,60.0,90.0],[910,10.0,60.0,90.0],[920,10.0,60.0,90.0],[930,10.0,60.0,90.0]]}]"#;
        assert!(metric_mean(neg_min, "host.disk.C.busy_pct", 950).is_err());
    }

    #[test]
    fn volume_admission_derives_root_drive_and_refuses_non_drive_paths() {
        let c_root = format!("{}:/corpus", 'C');
        let d_root = format!("{}:/corpus", 'D');
        let verbatim_c = format!(r"\\?\{}:\nested\root", 'c');

        assert_eq!(
            volume_admission(Path::new(&c_root), true).unwrap(),
            (
                "host.disk.C.busy_pct".to_string(),
                "host.disk.C.queue".to_string(),
                "disk:c,cpu=25".to_string(),
            )
        );
        assert_eq!(
            volume_admission(Path::new(&c_root), false).unwrap(),
            (
                "host.disk.C.busy_pct".to_string(),
                "host.disk.C.queue".to_string(),
                "disk:c,cpu=10".to_string(),
            )
        );
        assert_eq!(
            volume_admission(Path::new(&d_root), true).unwrap(),
            (
                "host.disk.D.busy_pct".to_string(),
                "host.disk.D.queue".to_string(),
                "disk:d,cpu=25".to_string(),
            )
        );
        assert_eq!(volume_letter(Path::new(&verbatim_c)).unwrap(), 'C');
        assert!(volume_letter(Path::new("//server/share/corpus")).is_err());
        assert!(volume_letter(Path::new(concat!(r"\\?", r"\UNC\server\share\corpus"))).is_err());
        assert!(volume_letter(Path::new("relative/corpus")).is_err());
    }
}
