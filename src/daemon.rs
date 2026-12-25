use crate::{
    child_io,
    engine::Engine,
    model::*,
    path_spelling, policy,
    watch::{self, Change},
    windows, wire,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{BufReader, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, SyncSender},
        Arc,
    },
    time::{Duration, Instant},
};
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub address: String,
    pub capability: String,
    pub pid: u32,
    pub protocol: u32,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    capability: String,
    command: String,
    #[serde(default)]
    args: Value,
}
#[derive(Clone)]
struct Job {
    root: String,
    full: bool,
    reconcile: bool,
    paths: Vec<PathBuf>,
    byte_cap: u64,
    epoch: u64,
}
enum Worker {
    Gate(String, String),
    Start(Job),
    ChunkStart(Vec<PathBuf>),
    ChunkEnd(Option<FailureClass>),
    Refused(PathBuf),
    Uncovered,
    Event(String, u64, Event),
    PartialLogical(String, u64),
    Usage(String, child_io::Usage),
    End(Job, bool),
}
fn send(tx: &SyncSender<Worker>, mut value: Worker, stop: &AtomicBool) -> bool {
    loop {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        match tx.try_send(value) {
            Ok(()) => return true,
            Err(mpsc::TrySendError::Full(v)) => {
                value = v;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return false,
        }
    }
}
struct ChunkStop {
    directory: PathBuf,
    operand: PathBuf,
    requested: bool,
}
impl ChunkStop {
    fn new(c: &Config) -> Result<Self> {
        let base = fs::canonicalize(std::env::temp_dir())?;
        policy::control_placement(&base, c)?;
        let directory = base.join(format!(
            "work-search-stop-{}-{}",
            std::process::id(),
            windows::capability()?
        ));
        fs::create_dir(&directory)?;
        Ok(Self {
            operand: directory.join("requested"),
            directory,
            requested: false,
        })
    }
    fn request(&mut self) -> Result<()> {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&self.operand)?;
        self.requested = true;
        Ok(())
    }
}
impl Drop for ChunkStop {
    fn drop(&mut self) {
        if self.requested {
            let _ = fs::remove_file(&self.operand);
        }
        let _ = fs::remove_dir(&self.directory);
    }
}
fn finish_input(writer: std::thread::JoinHandle<Result<()>>) -> Option<String> {
    match writer.join() {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(format!("collector input failed: {error}")),
        Err(_) => Some("collector input writer panicked".into()),
    }
}
type ChunkResult = (bool, Vec<(PathBuf, u64)>, Vec<InventoryCursor>, Option<FailureClass>);

fn read_chunk_stream<R: std::io::BufRead>(
    r: &mut R,
    root: &str,
    epoch: u64,
    event_tx: &SyncSender<Worker>,
    reader_stop: &AtomicBool,
) -> Result<ChunkResult> {
    let mut saw_done = false;
    let mut done = true;
    let mut upsert_bytes = 0u64;
    let mut files = Vec::new();
    let mut directories = Vec::new();
    let mut failure_class: Option<FailureClass> = None;
    let loop_res: Result<()> = (|| {
        while let Some(line) = wire::read_json_line(r, MAX_WIRE)? {
            if line.first() != Some(&b'{') {
                continue;
            }
            let event: Event = serde_json::from_slice(&line)?;
            match event {
                Event::Inventory {
                    files: f,
                    directories: d,
                } => {
                    files.extend(f);
                    directories.extend(d);
                }
                Event::Done {
                    root: ref id,
                    complete,
                    ..
                } => {
                    if *id != root {
                        return Err("collector root mismatch".into());
                    }
                    saw_done = true;
                    done &= complete;
                    if !send(
                        event_tx,
                        Worker::Event(root.to_owned(), epoch, event),
                        reader_stop,
                    ) {
                        return Err("stopped".into());
                    }
                }
                Event::Failed {
                    root: ref id,
                    class,
                    ..
                } => {
                    if *id != root {
                        return Err("collector root mismatch".into());
                    }
                    failure_class = Some(FailureClass::strongest(failure_class, class));
                    if !send(
                        event_tx,
                        Worker::Event(root.to_owned(), epoch, event),
                        reader_stop,
                    ) {
                        return Err("stopped".into());
                    }
                }
                Event::Upsert { ref record } => {
                    upsert_bytes = upsert_bytes.saturating_add(record.text.len() as u64);
                    if !send(
                        event_tx,
                        Worker::Event(root.to_owned(), epoch, event),
                        reader_stop,
                    ) {
                        return Err("stopped".into());
                    }
                }
                _ => {
                    if !send(
                        event_tx,
                        Worker::Event(root.to_owned(), epoch, event),
                        reader_stop,
                    ) {
                        return Err("stopped".into());
                    }
                }
            }
        }
        Ok(())
    })();
    if !saw_done {
        let _ = send(
            event_tx,
            Worker::PartialLogical(root.to_owned(), upsert_bytes),
            reader_stop,
        );
    }
    loop_res?;
    Ok((saw_done && done, files, directories, failure_class))
}

// Every metadata page and body chunk gets a fresh metrics gate and lineup ticket.
fn run_chunk(
    c: &Config,
    job: &Job,
    cursor: Option<Vec<InventoryCursor>>,
    tx: &SyncSender<Worker>,
    stop: &Arc<AtomicBool>,
) -> Result<ChunkResult> {
    if job.reconcile {
        return collect_chunk(c, job, cursor, tx, stop);
    }
    let inputs = match &cursor {
        Some(page) => page.iter().map(|item| item.path.clone()).collect(),
        None => job.paths.clone(),
    };
    if !send(tx, Worker::ChunkStart(inputs), stop) {
        return Err("stopped".into());
    }
    #[cfg(all(test, windows))]
    let inventory = cursor.is_some();
    let result = collect_chunk(c, job, cursor, tx, stop);
    #[cfg(all(test, windows))]
    cross_root::ticket(job, inventory, matches!(&result, Ok((true, _, _, _))));
    let exit = result.as_ref().err().map(|e| gap_class(&e.to_string()));
    send(tx, Worker::ChunkEnd(exit), stop);
    result
}

fn collect_chunk(
    c: &Config,
    job: &Job,
    cursor: Option<Vec<InventoryCursor>>,
    tx: &SyncSender<Worker>,
    stop: &Arc<AtomicBool>,
) -> Result<ChunkResult> {
    loop {
        if stop.load(Ordering::Relaxed) {
            return Err("stopped".into());
        }
        match child_io::gate(c, &job.root, &|| stop.load(Ordering::Relaxed)) {
            Ok(g) => {
                send(tx, Worker::Gate(job.root.clone(), g), stop);
                break;
            }
            Err(e) => {
                send(tx, Worker::Gate(job.root.clone(), e.to_string()), stop);
            }
        }
        for _ in 0..75 {
            if stop.load(Ordering::Relaxed) {
                return Err("stopped".into());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    let exe = std::env::current_exe()?;
    #[cfg(all(test, windows))]
    let exe = cross_root::collector(exe);
    if !policy::control_safe(&path_spelling::cli_path(&exe)) {
        return Err("unsafe executable argv".into());
    }
    let root_cfg = c
        .roots
        .iter()
        .find(|r| r.id == job.root)
        .ok_or("unknown root")?;
    let (_, _, uses_slot) = child_io::volume_admission(&root_cfg.path, job.full)?;
    let mut signal = ChunkStop::new(c)?;
    let mut cmd = child_io::command(&c.lineup);
    cmd.current_dir(&c.runtime)
        .arg("run")
        .arg("--stop-file")
        .arg(&signal.operand)
        .args(["--uses", uses_slot.as_str(), "--"])
        .arg(path_spelling::cli_path(&exe))
        .args(["collect", "--config-stdin", "--stop-file"])
        .arg(&signal.operand)
        .arg("--root")
        .arg(&job.root)
        .arg("--byte-cap")
        .arg(job.byte_cap.to_string());
    if job.full {
        cmd.arg("--full");
    }
    cmd.arg(if cursor.is_some() {
        "--inventory"
    } else {
        "--paths-stdin"
    });
    if cmd
        .get_args()
        .any(|a| !policy::control_safe(&a.to_string_lossy()))
    {
        return Err("shell metacharacter in control argv".into());
    }
    let (mut child, process_job) = child_io::spawn_job(
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null()),
    )?;
    let mut input = child.stdin.take().unwrap();
    // Two independent frames: immutable startup Config, then untrusted source paths/cursor.
    // A queued owner may not read stdin yet. Keep that backpressure off the
    // stop/usage polling thread, and join this writer after owned-tree cleanup.
    let config = c.clone();
    let paths = job.paths.clone();
    let mut writer = Some(std::thread::spawn(move || -> Result<()> {
        wire::write_json_line(&mut input, &config, wire::STDIN_FRAME_CAP)?;
        if let Some(cursor) = cursor {
            wire::write_json_line(&mut input, &cursor, wire::STDIN_FRAME_CAP)?;
        } else {
            wire::write_json_line(&mut input, &paths, wire::STDIN_FRAME_CAP)?;
        }
        Ok(())
    }));
    let output = child.stdout.take().unwrap();
    let event_tx = tx.clone();
    let reader_stop = stop.clone();
    let root = job.root.clone();
    let epoch = job.epoch;
    let mut reader = Some(std::thread::spawn(move || -> Result<ChunkResult> {
        let mut r = BufReader::new(output);
        read_chunk_stream(&mut r, &root, epoch, &event_tx, &reader_stop)
    }));
    // Keep the owned job cancellable and enforce its sampled read budget.
    let mut stop_started = None;
    let mut stop_error = None;
    let mut input_error = None;
    let mut output_result = None;
    let status = loop {
        if writer.as_ref().is_some_and(|w| w.is_finished()) {
            input_error = finish_input(writer.take().unwrap());
        }
        if reader.as_ref().is_some_and(|r| r.is_finished()) {
            output_result = Some(
                reader
                    .take()
                    .unwrap()
                    .join()
                    .map_err(|_| "collector reader panicked".into())
                    .and_then(|result| result),
            );
        }
        let usage = process_job.usage()?;
        // Preserve the immediate sampled read-cap guard. Only an ordinary stop
        // gives the native owner time to settle its own ticket and worker Job.
        if usage.read_bytes >= job.byte_cap {
            process_job.terminate();
            let _ = child.kill();
            break child.wait()?;
        }
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if (stop.load(Ordering::Relaxed)
            || input_error.is_some()
            || output_result.as_ref().is_some_and(|result| result.is_err()))
            && stop_started.is_none()
        {
            if let Err(error) = signal.request() {
                stop_error = Some(format!("collector stop request failed: {error}"));
                process_job.terminate();
                let _ = child.kill();
                break child.wait()?;
            }
            stop_started = Some(Instant::now());
        }
        if stop_started.is_some_and(|started: Instant| started.elapsed() >= Duration::from_secs(5))
        {
            stop_error = Some("collector stop grace expired; native settlement unconfirmed".into());
            process_job.terminate();
            let _ = child.kill();
            break child.wait()?;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    send(
        tx,
        Worker::Usage(job.root.clone(), process_job.usage()?),
        stop,
    );
    drop(process_job);
    if let Some(writer) = writer {
        if let Some(error) = finish_input(writer) {
            input_error = Some(error);
        }
    }
    let result = match output_result {
        Some(result) => result,
        None => reader
            .unwrap()
            .join()
            .map_err(|_| "collector reader panicked")?,
    };
    finalize_chunk_exit(stop_error, input_error, status.success(), status.code(), &status.to_string(), result)
}

fn classify_chunk_exit(code: Option<i32>, status_text: &str) -> String {
    match code {
        Some(75) => "lineup admission contention timed out; retry".into(),
        Some(130) => "lineup ticket ended before collection started; retry".into(),
        Some(2) => "lineup refused the request as invalid or unschedulable".into(),
        _ => format!("collector incomplete/failed: {status_text}; root stays stale"),
    }
}

fn finalize_chunk_exit(
    stop_error: Option<String>,
    input_error: Option<String>,
    success: bool,
    exit_code: Option<i32>,
    status_text: &str,
    result: Result<ChunkResult>,
) -> Result<ChunkResult> {
    if let Some(error) = stop_error {
        return Err(error.into());
    }
    if !success && matches!(exit_code, Some(75 | 130 | 2)) {
        return Err(classify_chunk_exit(exit_code, status_text).into());
    }
    if let Some(error) = input_error {
        return Err(error.into());
    }
    let (complete, files, directories, failure_class) = result?;
    if !success {
        return Err(classify_chunk_exit(exit_code, status_text).into());
    }
    Ok((complete, files, directories, failure_class))
}
fn json_frame_len<T: serde::Serialize>(value: &T) -> usize {
    serde_json::to_vec(value)
        .map(|v| v.len().saturating_add(1))
        .unwrap_or(usize::MAX)
}

fn take_bounded_cursors(
    directories: &mut std::collections::VecDeque<InventoryCursor>,
    visited: &mut HashSet<String>,
    frame_cap: usize,
) -> (Vec<InventoryCursor>, Vec<PathBuf>) {
    let mut cursors = Vec::new();
    let mut refused = Vec::new();
    while cursors.len() < 32 {
        let Some(cursor) = directories.pop_front() else {
            break;
        };
        let norm = policy::normalized(&cursor.path);
        if cursor.offset == 0 && visited.contains(&norm) {
            continue;
        }
        if json_frame_len(&[&cursor]) > frame_cap {
            if cursor.offset == 0 {
                visited.insert(norm);
            }
            refused.push(cursor.path);
            continue;
        }
        cursors.push(cursor);
        if json_frame_len(&cursors) > frame_cap {
            let overflowed = cursors.pop().unwrap();
            directories.push_front(overflowed);
            break;
        }
        if cursors.last().is_some_and(|c| c.offset == 0) {
            visited.insert(norm);
        }
    }
    (cursors, refused)
}

fn body_chunks_bounded(files: Vec<(PathBuf, u64)>, frame_cap: usize) -> (Vec<Vec<PathBuf>>, Vec<PathBuf>) {
    // 32 MiB logical chunks leave headroom for Python/native ledger reads and pipes
    // under each independent 256 MiB sampled process-tree guard, while also keeping
    // the serialized stdin path-array frame strictly within `frame_cap`.
    let mut chunks = Vec::new();
    let mut refused = Vec::new();
    let mut paths = Vec::new();
    let mut size = 0;
    for (path, cost) in files {
        if json_frame_len(&[&path]) > frame_cap {
            refused.push(path);
            continue;
        }
        if !paths.is_empty() && (size + cost > 32 * MIB || paths.len() >= 512) {
            chunks.push(std::mem::take(&mut paths));
            size = 0;
        }
        paths.push(path);
        if paths.len() > 1 && json_frame_len(&paths) > frame_cap {
            let last = paths.pop().unwrap();
            chunks.push(std::mem::take(&mut paths));
            paths.push(last);
            size = cost;
        } else {
            size += cost;
        }
    }
    if !paths.is_empty() {
        chunks.push(paths);
    }
    (chunks, refused)
}

#[cfg(test)]
fn body_chunks(files: Vec<(PathBuf, u64)>) -> Vec<Vec<PathBuf>> {
    body_chunks_bounded(files, wire::STDIN_FRAME_CAP).0
}
fn unseen_sources(
    engine: &Engine,
    root: &str,
    seen: &HashSet<String>,
    complete: bool,
) -> Vec<String> {
    if !complete {
        return vec![];
    }
    engine
        .records
        .values()
        .filter(|r| r.root == root && r.kind != "session" && !seen.contains(&r.source_id))
        .map(|r| r.source_id.clone())
        .collect()
}
fn run_worker(c: Config, rx: mpsc::Receiver<Job>, tx: SyncSender<Worker>, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::Relaxed) {
        let job = match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(j) => j,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(_) => break,
        };
        if !send(&tx, Worker::Start(job.clone()), &stop) {
            break;
        }
        let result = (|| -> Result<()> {
            if job.full {
                let (ok, _, _, _) = run_chunk(&c, &job, None, &tx, &stop)?;
                if !ok {
                    return Err("one or more chunks incomplete; unseen records retained".into());
                }
                return Ok(());
            }
            let root = c
                .roots
                .iter()
                .find(|r| r.id == job.root)
                .ok_or("unknown root")?;
            let starts = if job.paths.is_empty() {
                vec![root.path.clone()]
            } else {
                job.paths.clone()
            };
            let mut directories: std::collections::VecDeque<_> = starts
                .into_iter()
                .map(|path| InventoryCursor {
                    path,
                    offset: 0,
                    revision: None,
                })
                .collect();
            let mut visited = HashSet::new();
            let mut files = Vec::new();
            let mut metadata_bytes = 0usize;
            let mut pages = 0usize;
            let mut complete = true;
            while !directories.is_empty() {
                let (cursors, refused_cursors) =
                    take_bounded_cursors(&mut directories, &mut visited, wire::STDIN_FRAME_CAP);
                for refused_path in refused_cursors {
                    if !job.reconcile {
                        send(&tx, Worker::Refused(refused_path.clone()), &stop);
                    }
                    complete = false;
                    send(
                        &tx,
                        Worker::Event(
                            job.root.clone(),
                            job.epoch,
                            Event::Gap {
                                path: path_spelling::cli_path(&refused_path),
                                reason: "inventory cursor exceeds 1 MiB stdin frame budget".into(),
                            },
                        ),
                        &stop,
                    );
                }
                if cursors.is_empty() {
                    continue;
                }
                pages += cursors.len();
                if pages > 2_000_000 {
                    send(&tx, Worker::Uncovered, &stop);
                    return Err("inventory page count bound".into());
                }
                let (page_complete, f, d, _) = run_chunk(
                    &c,
                    &Job {
                        paths: vec![],
                        ..job.clone()
                    },
                    Some(cursors),
                    &tx,
                    &stop,
                )
                .inspect_err(|_| {
                    // An aborted inventory also drops the earlier file list and
                    // any remaining cursors. They have no body outcome.
                    if !job.reconcile && (!files.is_empty() || !directories.is_empty()) {
                        send(&tx, Worker::Uncovered, &stop);
                    }
                })?;
                complete &= page_complete;
                metadata_bytes += f
                    .iter()
                    .map(|(p, _)| p.as_os_str().len() * 2 + 64)
                    .sum::<usize>();
                if files.len() + f.len() > MAX_RECORDS
                    || metadata_bytes > 128 * MIB as usize
                    || directories.len() + d.len() > MAX_RECORDS
                {
                    send(&tx, Worker::Uncovered, &stop);
                    return Err("inventory RAM/count bound".into());
                }
                files.extend(f);
                directories.extend(d);
            }
            let (chunks, refused_paths) = body_chunks_bounded(files, wire::STDIN_FRAME_CAP);
            for refused_path in refused_paths {
                if !job.reconcile {
                    send(&tx, Worker::Refused(refused_path.clone()), &stop);
                }
                complete = false;
                send(
                    &tx,
                    Worker::Event(
                        job.root.clone(),
                        job.epoch,
                        Event::Gap {
                            path: path_spelling::cli_path(&refused_path),
                            reason: "path exceeds 1 MiB collector stdin frame budget".into(),
                        },
                    ),
                    &stop,
                );
            }
            for paths in chunks {
                let result = run_chunk(
                    &c,
                    &Job {
                        paths,
                        ..job.clone()
                    },
                    None,
                    &tx,
                    &stop,
                );
                match result {
                    Ok((chunk_complete, _, _, _)) => complete &= chunk_complete,
                    Err(e) => {
                        complete = false;
                        send(
                            &tx,
                            Worker::Event(
                                job.root.clone(),
                                job.epoch,
                                Event::Gap {
                                    path: job.root.clone(),
                                    reason: e.to_string(),
                                },
                            ),
                            &stop,
                        );
                    }
                }
                if stop.load(Ordering::Relaxed) {
                    return Err("stopped".into());
                }
            }
            if complete {
                Ok(())
            } else {
                Err("one or more chunks incomplete; unseen records retained".into())
            }
        })();
        if let Err(ref e) = result {
            send(
                &tx,
                Worker::Event(
                    job.root.clone(),
                    job.epoch,
                    Event::Gap {
                        path: job.root.clone(),
                        reason: e.to_string(),
                    },
                ),
                &stop,
            );
        }
        if !send(&tx, Worker::End(job, result.is_ok()), &stop) {
            break;
        }
    }
}
type RootWatch = (String, watch::Watch, mpsc::Receiver<Change>);
// One bounded channel per root, so one root's notification churn cannot make a
// different root lose notifications. Each watch thread applies the lexical
// exclusion policy before a batch takes channel capacity.
fn start_root_watches(
    c: &Config,
    stop: &Arc<AtomicBool>,
    capacity: usize,
) -> (Vec<RootWatch>, Vec<(String, String)>) {
    let mut started = Vec::new();
    let mut failed = Vec::new();
    for root in &c.roots {
        let (tx, rx) = mpsc::sync_channel(capacity);
        let filter = c.clone();
        match watch::start(root, tx, stop.clone(), move |p| {
            policy::watch_path(p, &filter)
        }) {
            Ok(w) => started.push((root.id.clone(), w, rx)),
            Err(e) => failed.push((root.id.clone(), e.to_string())),
        }
    }
    (started, failed)
}
// Normalized spellings of the root's ledger state (known instances, indexed ledger
// locators and instances) and of every ancestor directory of them.
fn ledger_state_spellings(root: &str, engine: &Engine, known: &KnownInstances) -> HashSet<String> {
    let mut sources: HashSet<String> = HashSet::new();
    if let Some(set) = known.get(root) {
        sources.extend(set.iter().map(|p| policy::normalized(p)));
    }
    for r in engine
        .records
        .values()
        .filter(|r| r.root == root && r.kind == "ledger")
    {
        if let Locator::Ledger { ledger, .. } = &r.locator {
            sources.insert(policy::normalized(Path::new(ledger)));
        }
        if !r.instance.is_empty() {
            sources.insert(policy::normalized(Path::new(&r.instance)));
        }
    }
    let mut out = HashSet::new();
    for source in &sources {
        let mut cur = source.trim_end_matches('/');
        // An inserted spelling already brought all of its ancestors.
        while out.insert(cur.to_owned()) {
            match cur.rfind('/') {
                Some(i) if i > 0 => cur = &cur[..i],
                _ => break,
            }
        }
    }
    out
}
// Whether a change notification can invalidate a visible ledger projection. A
// present path keeps the conservative rule (anything that is not an ordinary
// document). A missing path is relevant when it names a ledger source, may have
// been a directory (no extension), or was an ancestor of known ledger state; an
// unrelated deleted file such as an editor swap file is not. `ledger_state` caches
// ledger_state_spellings per root for one serve-loop pass.
fn ledger_relevant_change(
    p: &Path,
    root: &str,
    engine: &Engine,
    known: &KnownInstances,
    ledger_state: &mut HashMap<String, HashSet<String>>,
) -> bool {
    if p.exists() {
        return !policy::eligible(p);
    }
    if policy::ledger_named(p) || p.extension().is_none() {
        return true;
    }
    let normalized = policy::normalized(p);
    ledger_state
        .entry(root.to_owned())
        .or_insert_with(|| ledger_state_spellings(root, engine, known))
        .contains(normalized.trim_end_matches('/'))
}
// Notifications may spell a name in 8.3 short form, and the short spelling of a
// deleted entry no longer resolves to its long name. Resolve the nearest surviving
// ancestor and add every recorded child beneath it that no longer exists, at its
// recorded long spelling. Recorded children are indexed locators plus `candidates`:
// the root's parked and metadata-only spellings, which need not be indexed. Only a
// confirmed absence counts: a child whose metadata cannot be read is returned as
// unverified instead of being treated as deleted.
#[derive(Debug, Default, PartialEq)]
struct ResolvedDeletion {
    spellings: Vec<String>,
    unverified: Vec<PathBuf>,
}
fn deleted_spellings(
    engine: &Engine,
    root: &str,
    root_path: &Path,
    deleted: &str,
    candidates: &[String],
) -> ResolvedDeletion {
    let mut out = ResolvedDeletion {
        spellings: vec![deleted.to_owned()],
        unverified: vec![],
    };
    let deleted_path = Path::new(deleted);
    if !policy::short_name_spelling(deleted_path) {
        return out;
    }
    let Some(ancestor) = deleted_path
        .ancestors()
        .skip(1)
        .filter(|a| policy::within(a, root_path))
        .find(|a| a.is_dir())
    else {
        return out;
    };
    let Ok(ancestor) = fs::canonicalize(ancestor) else {
        return out;
    };
    if !policy::within(&ancestor, root_path) {
        return out;
    }
    let base = PathBuf::from(path_spelling::cli_path(&ancestor));
    let mut checked: HashMap<PathBuf, Option<bool>> = HashMap::new();
    let recorded = engine
        .records
        .values()
        .filter(|r| r.root == root)
        .flat_map(|r| {
            let located = match &r.locator {
                Locator::Document { path, .. } => Some(path.as_str()),
                Locator::Ledger { ledger, .. } => Some(ledger.as_str()),
                Locator::Session { .. } => None,
            };
            located
                .into_iter()
                .chain((!r.instance.is_empty()).then_some(r.instance.as_str()))
        })
        .chain(candidates.iter().map(String::as_str));
    for spelling in recorded {
        let Ok(rest) = Path::new(spelling).strip_prefix(&base) else {
            continue;
        };
        let Some(first) = rest.components().next() else {
            continue;
        };
        let child = base.join(first);
        let state = *checked
            .entry(child.clone())
            .or_insert_with(|| match fs::symlink_metadata(&child) {
                Ok(_) => Some(false),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(true),
                Err(_) => None,
            });
        match state {
            Some(true) => out.spellings.push(path_spelling::cli_path(&child)),
            Some(false) => {}
            None => out.unverified.push(child),
        }
    }
    out.spellings.sort();
    out.spellings.dedup();
    out.unverified.sort();
    out.unverified.dedup();
    out
}
// Parked paths are keyed by long spelling, so a later 8.3-spelled notification or
// job for the same entry still refreshes it.
fn long_spelling(p: &Path) -> PathBuf {
    if policy::short_name_spelling(p) {
        if let Ok(canonical) = fs::canonicalize(p) {
            return canonical;
        }
    }
    p.to_path_buf()
}
fn unpark_spellings(s: &mut RootStatus, p: &Path) {
    s.unpark(p);
    s.unpark(&long_spelling(p));
}
// A processed deletion leaves the index accurate for that path, so parked entries at
// or beneath every resolved spelling are settled, and the job's park step skips them.
fn settle_deleted_parked(s: &mut RootStatus, spellings: &[String], deleted: &mut HashSet<String>) {
    for spelling in spellings {
        s.unpark_within(Path::new(spelling));
        deleted.insert(path_spelling::normalized(Path::new(spelling)));
    }
}
fn park_failed_paths(s: &mut RootStatus, paths: &[PathBuf], deleted: &HashSet<String>) {
    for p in paths {
        if !deleted.contains(&path_spelling::normalized(p)) {
            s.park(&long_spelling(p));
        }
    }
}
const MAX_METADATA_ENTRIES: usize = 4096;
const MAX_METADATA_BYTES: usize = 64 * 1024;
fn metadata_cost(m: &MetadataOnly) -> usize {
    m.path.len() + m.modified.len() + 64
}
// Records or refreshes one metadata-only entry within the root's bounds: at most
// MAX_METADATA_ENTRIES entries whose total cost stays strictly below
// MAX_METADATA_BYTES, also after a refresh whose revision grows. An entry that does
// not fit is not listed; a refreshed entry that no longer fits is withdrawn rather
// than shown at an outdated revision. The refusal names the path in a gap and leaves
// coverage_debt, so later successful jobs cannot make the listing look complete; only
// a reconcile that lists every entry clears it. Returns whether the entry is listed.
fn admit_metadata(s: &mut RootStatus, entry: MetadataOnly) -> bool {
    let existing = s.metadata_only.iter().position(|m| m.path == entry.path);
    let total: usize = s.metadata_only.iter().map(metadata_cost).sum();
    let (others, others_cost) = match existing {
        Some(i) => (s.metadata_only.len() - 1, total - metadata_cost(&s.metadata_only[i])),
        None => (s.metadata_only.len(), total),
    };
    if others < MAX_METADATA_ENTRIES && others_cost + metadata_cost(&entry) < MAX_METADATA_BYTES {
        match existing {
            Some(i) => s.metadata_only[i] = entry,
            None => s.metadata_only.push(entry),
        }
        return true;
    }
    if let Some(i) = existing {
        s.metadata_only.remove(i);
    }
    s.coverage_debt = true;
    bounded_push(
        &mut s.gaps,
        format!(
            "metadata inventory bound reached ({MAX_METADATA_ENTRIES} entries or {MAX_METADATA_BYTES} bytes); not listed: {}",
            entry.path
        ),
    );
    false
}
// A reconcile that completes rebuilt the whole metadata-only listing, so it settles the
// root's coverage debt, unless it could not list an entry itself.
fn settle_reconcile_coverage(s: &mut RootStatus, metadata_refused: bool) {
    s.coverage_debt = metadata_refused;
    s.clear_parked();
}
// Records a metadata observation. During a reconcile, the observation supersedes the
// saved pre-reconcile entry for the same path whether or not it can be listed, so an
// incomplete reconcile never restores the obsolete revision of an entry it observed
// but had to refuse. `prior` is empty outside a reconcile.
fn observe_metadata(s: &mut RootStatus, prior: &mut Vec<MetadataOnly>, entry: MetadataOnly) -> bool {
    prior.retain(|m| m.path != entry.path);
    admit_metadata(s, entry)
}
// A successful ledger view confirms the instance's admission, so a metadata-only entry
// left by an earlier refused admission of it no longer describes it. The entry leaves
// the listing and anything an in-flight reconcile may restore; a later refusal is
// observed and listed again. Coverage debt is untouched.
fn retire_admitted_instance(s: &mut RootStatus, prior: &mut Vec<MetadataOnly>, instance: String) {
    let instance = metadata_spelling(instance);
    s.metadata_only.retain(|m| m.path != instance);
    prior.retain(|m| m.path != instance);
}
// A reconcile rebuilds the metadata-only list from what it observes. When it ends
// incomplete, entries it neither observed nor saw deleted are restored rather than
// lost: an entry whose metadata could not be read stays at its last observed state,
// next to the gap that reports the uncertainty, until a later pass refreshes it.
fn restore_unrefreshed_metadata(s: &mut RootStatus, prior: Vec<MetadataOnly>) {
    for m in prior {
        if !s.metadata_only.iter().any(|n| n.path == m.path) {
            admit_metadata(s, m);
        }
    }
}
fn forget_metadata_within(list: &mut Vec<MetadataOnly>, deleted: &Path) {
    list.retain(|m| !policy::within(Path::new(&m.path), deleted));
}
// A confirmed deletion leaves neither the current metadata-only listing nor the listing
// an in-flight reconcile may restore, so an incomplete pass cannot bring it back.
fn forget_deleted_metadata(s: &mut RootStatus, prior: &mut Vec<MetadataOnly>, deleted: &Path) {
    forget_metadata_within(&mut s.metadata_only, deleted);
    forget_metadata_within(prior, deleted);
}
// Spellings a short-name deletion is resolved against besides indexed locators: parked
// failures and metadata-only entries, neither of which need be indexed.
fn deletion_candidates(s: &RootStatus) -> Vec<String> {
    s.parked_spellings()
        .map(str::to_owned)
        .chain(s.metadata_only.iter().map(|m| m.path.clone()))
        .collect()
}
// Metadata-only entries are kept at their long spelling, like indexed locators, so a
// later deletion by either spelling finds them and one file never has two entries. A
// short spelling that no longer resolves is kept as observed.
fn metadata_spelling(path: String) -> String {
    if !policy::short_name_spelling(Path::new(&path)) {
        return path;
    }
    path_spelling::expand_short(Path::new(&path))
        .map(|p| path_spelling::cli_path(&p))
        .unwrap_or(path)
}
// Public neutral upserts never enter collector-owned namespaces: only the collector
// writes `document:` and `ledger:` source IDs, so a neutral producer cannot replace
// collector content outside the root's freshness accounting.
fn admit_neutral_upsert(
    record: &mut Record,
    c: &Config,
    statuses: &HashMap<String, RootStatus>,
) -> Result<()> {
    if record.kind == "ledger"
        || record.source_id.starts_with("ledger:")
        || !record.instance.is_empty()
        || matches!(record.locator, Locator::Ledger { .. })
    {
        return Err("ledger records and instance attribution are collector-only".into());
    }
    if record.source_id.starts_with("document:") {
        return Err("neutral upsert cannot replace the collector-owned document namespace".into());
    }
    if !statuses.contains_key(&record.root) {
        return Err("unknown root".into());
    }
    if let Locator::Document {
        ref mut path,
        ref mut aliases,
        ..
    } = record.locator
    {
        let p = policy::canonical_allowed(Path::new(path.as_str()), &c.roots)?;
        if !policy::eligible(&p) || c.exclude_paths.iter().any(|e| policy::within(&p, e)) {
            return Err("neutral document path not eligible".into());
        }
        if !c
            .roots
            .iter()
            .any(|r| r.id == record.root && policy::within(&p, &r.path))
        {
            return Err("neutral source locator outside policy".into());
        }
        *path = path_spelling::cli_path(&p);
        for alias in aliases.iter_mut() {
            let ap = policy::canonical_allowed(Path::new(alias.as_str()), &c.roots)?;
            if !policy::eligible(&ap) || c.exclude_paths.iter().any(|e| policy::within(&ap, e)) {
                return Err("neutral document alias not eligible".into());
            }
            if !c
                .roots
                .iter()
                .any(|r| r.id == record.root && policy::within(&ap, &r.path))
            {
                return Err("neutral source alias outside policy".into());
            }
            *alias = path_spelling::cli_path(&ap);
        }
    }
    Ok(())
}
// Withdraw all collector/public ledger units for a root as soon as a
// potentially relevant event arrives, before gate/queue/walk failure is possible.
fn revoke_ledgers(engine: &mut Engine, root: &str) -> bool {
    #[cfg(all(test, windows))]
    cross_root::revoking(root);
    let ids: Vec<_> = engine
        .records
        .values()
        .filter(|r| r.root == root && r.kind == "ledger")
        .map(|r| r.source_id.clone())
        .collect();
    let changed = !ids.is_empty();
    for id in ids {
        engine.delete(&id, "index");
    }
    changed
}
fn upsert_visible(engine: &mut Engine, record: Record, epoch: u64, current: u64) -> Result<bool> {
    if record.kind == "ledger" && epoch != current {
        return Ok(false);
    }
    engine.upsert(record)?;
    Ok(true)
}
fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}
// FNV-1a: a stable digest of the canonical state path for the start-lock name.
fn fnv1a64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}
#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexW(attributes: windows::Handle, initial_owner: i32, name: *const u16) -> windows::Handle;
    fn ReleaseMutex(mutex: windows::Handle) -> i32;
}
// One starter at a time per state path, serialized by a named kernel mutex derived
// from the canonical state path. The kernel releases it when its owner exits for any
// reason, and it leaves nothing on disk, so no file beside the state path is claimed.
struct StartLock {
    #[cfg(windows)]
    mutex: usize,
}
impl StartLock {
    fn acquire(state: &Path) -> Result<Self> {
        let parent = fs::canonicalize(
            state
                .parent()
                .ok_or("state requires explicit private directory")?,
        )?;
        let name = state.file_name().ok_or("state path requires a file name")?;
        let identity = path_spelling::normalized(&parent.join(name));
        #[cfg(windows)]
        {
            let wide: Vec<u16> = format!(
                "Global\\work-search-discovery-{:016x}",
                fnv1a64(identity.as_bytes())
            )
            .encode_utf16()
            .chain(Some(0))
            .collect();
            let mutex = unsafe { CreateMutexW(std::ptr::null_mut(), 0, wide.as_ptr()) };
            if mutex.is_null() {
                return Err(format!(
                    "discovery lock unavailable; takeover refused: {}",
                    std::io::Error::last_os_error()
                )
                .into());
            }
            // WAIT_OBJECT_0, or WAIT_ABANDONED when a previous owner died holding it.
            match unsafe { windows::WaitForSingleObject(mutex, 0) } {
                0 | 0x80 => Ok(Self {
                    mutex: mutex as usize,
                }),
                _ => {
                    unsafe { windows::CloseHandle(mutex) };
                    Err("another starter holds the discovery lock; takeover refused".into())
                }
            }
        }
        #[cfg(not(windows))]
        {
            // Takeover is refused off Windows (no PID liveness proof); nothing to hold.
            let _ = identity;
            Ok(Self {})
        }
    }
}
#[cfg(windows)]
impl Drop for StartLock {
    fn drop(&mut self) {
        unsafe {
            ReleaseMutex(self.mutex as windows::Handle);
            windows::CloseHandle(self.mutex as windows::Handle);
        }
    }
}
#[cfg(test)]
thread_local! {
    // Test-only interruption point inside publication; a match panics like a crash.
    static INTERRUPT_AT: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}
fn interruption_point(_name: &'static str) {
    #[cfg(test)]
    if INTERRUPT_AT.with(|at| at.get()) == Some(_name) {
        panic!("simulated interruption at {_name}");
    }
}
#[cfg(windows)]
pub(crate) fn current_user_sid() -> Result<String> {
    let b = child_io::output_bounded(
        child_io::system_command("whoami.exe")?.args(["/user", "/fo", "csv", "/nh"]),
        4096,
        Duration::from_secs(15),
        &|| false,
    )?;
    let s = String::from_utf8(b)?;
    let sid = s
        .split(',')
        .nth(1)
        .ok_or("whoami SID unavailable")?
        .trim()
        .trim_matches('"')
        .to_owned();
    if !sid.starts_with("S-1-")
        || !sid
            .chars()
            .all(|c| c.is_ascii_digit() || c == 'S' || c == '-')
    {
        return Err("invalid user SID".into());
    }
    Ok(sid)
}
fn restrict_to_current_user(file: &fs::File, path: &Path, _sid: &str) -> Result<()> {
    #[cfg(windows)]
    {
        let _ = file;
        // Bounded like every other helper: a hung icacls cannot hold startup forever.
        child_io::output_bounded(
            child_io::system_command("icacls.exe")?
                .arg(path)
                .arg("/inheritance:r")
                .arg("/grant:r")
                .arg(format!("*{_sid}:(F)")),
            64 * 1024,
            Duration::from_secs(15),
            &|| false,
        )
        .map_err(|e| format!("cannot restrict state ACL: {e}"))?;
    }
    #[cfg(unix)]
    {
        let _ = path;
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
// Stage the complete record in a new, uniquely named sibling restricted to the current
// user, then publish it by atomic replace. The staging name is created exclusively, so
// no existing file is ever opened, overwritten or removed. An interruption at any point
// leaves the state path absent, holding the previous valid record, or holding the
// complete new record; a crash can leave only this attempt's own staging file.
fn publish_state(path: &Path, state: &State) -> Result<()> {
    #[cfg(windows)]
    let sid = current_user_sid()?;
    #[cfg(not(windows))]
    let sid = String::new();
    let staged = sibling(
        path,
        &format!(".{}-{}.new", std::process::id(), &windows::capability()?[..16]),
    );
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged)?;
    let staged_result = (|| -> Result<()> {
        interruption_point("staged-empty");
        restrict_to_current_user(&file, &staged, &sid)?;
        file.write_all(&serde_json::to_vec(state)?)?;
        file.sync_all()?;
        interruption_point("staged-complete");
        Ok(())
    })();
    drop(file);
    if let Err(e) = staged_result {
        let _ = fs::remove_file(&staged);
        return Err(e);
    }
    let mut attempt = 0;
    loop {
        match fs::rename(&staged, path) {
            Ok(()) => return Ok(()),
            Err(e) if attempt < 4 && e.kind() == std::io::ErrorKind::PermissionDenied => {
                attempt += 1;
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                let _ = fs::remove_file(&staged);
                return Err(e.into());
            }
        }
    }
}
// The only record taken over is one this daemon's writer could have produced: the
// exact compact serialization of a protocol-1 State whose address is the canonical
// spelling of a bound 127.0.0.1 port, whose capability is the 64 lowercase hex digits
// of an OS-random 256-bit value, and whose PID names a real process. Anything else,
// even complete and parseable, cannot be attributed to work-search.
fn writer_record(bytes: &[u8]) -> std::result::Result<State, String> {
    let state: State = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    if state.protocol != 1 {
        return Err("unsupported protocol".into());
    }
    let bound = state
        .address
        .parse::<SocketAddr>()
        .is_ok_and(|a| {
            a.ip() == std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                && a.port() != 0
                && a.to_string() == state.address
        });
    if !bound {
        return Err("address is not a bound 127.0.0.1 port in canonical spelling".into());
    }
    if state.capability.len() != 64
        || !state
            .capability
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("capability is not 64 lowercase hex digits".into());
    }
    if state.pid == 0 {
        return Err("PID 0 is not a process".into());
    }
    if serde_json::to_vec(&state).map_err(|e| e.to_string())? != bytes {
        return Err("bytes are not the writer's exact serialization".into());
    }
    Ok(state)
}
fn write_state(path: &Path, state: &State) -> Result<()> {
    let parent = path
        .parent()
        .ok_or("state requires explicit private directory")?;
    if !parent.is_dir() {
        return Err("state parent directory must exist and be private".into());
    }
    // The lock covers check and publication, so concurrent starters cannot both publish.
    let _lock = StartLock::acquire(path)?;
    match fs::File::open(path) {
        Ok(file) => {
            let old = child_io::bounded_read(&file, 64 * 1024)?;
            drop(file);
            // Only proven stale state is taken over: a record the writer could have
            // produced whose daemon is gone. Publication never leaves partial bytes at
            // the state path, so empty, zero-filled, truncated, impossible or other
            // content cannot be attributed to work-search; it refuses takeover and is
            // kept unchanged.
            let old = writer_record(&old).map_err(|e| {
                format!("discovery file is not a work-search record; takeover refused and file kept: {e}")
            })?;
            if windows::process_alive(old.pid)? {
                return Err("state PID is alive; takeover refused".into());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    publish_state(path, state)
}
pub fn read_state(state_path: &Path) -> Result<State> {
    let b = child_io::bounded_read(fs::File::open(state_path)?, 64 * 1024)?;
    let state: State = serde_json::from_slice(&b)?;
    if state.protocol != 1 {
        return Err("unsupported state protocol".into());
    }
    let address: SocketAddr = state.address.parse()?;
    if !address.ip().is_loopback() {
        return Err("state endpoint must be loopback".into());
    }
    Ok(state)
}

#[derive(Debug)]
pub enum PinnedClientError {
    Connect(String),
    Send(String),
    UncertainAfterSend(String),
    DaemonRejected(String),
}

impl std::fmt::Display for PinnedClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(e) | Self::Send(e) | Self::UncertainAfterSend(e) | Self::DaemonRejected(e) => {
                f.write_str(e)
            }
        }
    }
}

impl std::error::Error for PinnedClientError {}

pub fn client_pinned(
    state: &State,
    command: &str,
    args: Value,
) -> std::result::Result<Value, PinnedClientError> {
    if state.protocol != 1 {
        return Err(PinnedClientError::Connect("unsupported state protocol".into()));
    }
    let address: SocketAddr = state
        .address
        .parse()
        .map_err(|e: std::net::AddrParseError| PinnedClientError::Connect(e.to_string()))?;
    if !address.ip().is_loopback() {
        return Err(PinnedClientError::Connect("state endpoint must be loopback".into()));
    }
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2))
        .map_err(|e| PinnedClientError::Connect(e.to_string()))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| PinnedClientError::Connect(e.to_string()))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| PinnedClientError::Connect(e.to_string()))?;
    wire::write_json_line(
        &mut stream,
        &Request {
            capability: state.capability.clone(),
            command: command.into(),
            args,
        },
        MAX_WIRE,
    )
    .map_err(|e| PinnedClientError::Send(e.to_string()))?;
    let line = wire::read_json_line(&mut BufReader::new(stream), MAX_WIRE)
        .map_err(|e| PinnedClientError::UncertainAfterSend(e.to_string()))?
        .ok_or_else(|| PinnedClientError::UncertainAfterSend("no daemon response".into()))?;
    let value: Value = serde_json::from_slice(&line)
        .map_err(|e| PinnedClientError::UncertainAfterSend(e.to_string()))?;
    if let Some(e) = value.get("error") {
        return Err(PinnedClientError::DaemonRejected(e.to_string()));
    }
    Ok(value)
}

pub fn client(state_path: &Path, command: &str, args: Value) -> Result<Value> {
    let state = read_state(state_path)?;
    client_pinned(&state, command, args).map_err(Into::into)
}
fn authorized(a: &str, b: &str) -> bool {
    let mut diff = a.len() ^ b.len();
    for (i, x) in b.bytes().enumerate() {
        diff |= (x ^ a.as_bytes().get(i).copied().unwrap_or(0)) as usize;
    }
    diff == 0
}
pub fn mark_change(status: &mut RootStatus, overflow: bool) {
    status.stale = true;
    status.queued = true;
    status.last_change_ms = now_ms();
    if overflow {
        status.overflow += 1;
    }
}
fn health(roots: &[Root], statuses: &HashMap<String, RootStatus>) -> Value {
    let mut unavailable = Vec::new();
    let mut stale = Vec::new();
    for root in roots {
        if !root.path.is_dir() || !statuses.get(&root.id).is_some_and(|s| s.watching) {
            unavailable.push(root.id.clone());
        }
        if statuses.get(&root.id).is_some_and(|s| s.stale) {
            stale.push(root.id.clone());
        }
    }
    json!({"healthy": unavailable.is_empty(), "unavailable_roots": unavailable, "stale_roots": stale})
}
const MAX_TRANSIENT_RETRIES: u32 = 3;
const DEFERRED_RETRY_DELAY: Duration = Duration::from_secs(15);

#[derive(Debug, PartialEq, Eq)]
enum EndDisposition {
    Done,
    DoneWithCoverageDebt,
    Requeue {
        delay: Duration,
        counts_attempt: bool,
    },
    Park,
}

fn end_disposition(
    complete: bool,
    reconcile: bool,
    class: Option<FailureClass>,
    attempts: u32,
) -> EndDisposition {
    if complete {
        return EndDisposition::Done;
    }
    if reconcile {
        return EndDisposition::DoneWithCoverageDebt;
    }
    match class {
        Some(FailureClass::Deferred) => EndDisposition::Requeue {
            delay: DEFERRED_RETRY_DELAY,
            counts_attempt: false,
        },
        Some(FailureClass::Transient) if attempts < MAX_TRANSIENT_RETRIES => {
            EndDisposition::Requeue {
                delay: Duration::from_millis(250u64 << attempts),
                counts_attempt: true,
            }
        }
        _ => EndDisposition::Park,
    }
}

#[derive(Default)]
struct KnownInstances {
    by_root: HashMap<String, HashSet<PathBuf>>,
    total_count: usize,
    total_bytes: usize,
}

impl KnownInstances {
    fn entry_bytes(path: &Path) -> usize {
        path.as_os_str().len() * 2 + 64
    }

    fn insert(&mut self, root: &str, path: PathBuf) -> std::result::Result<bool, ()> {
        let set = self.by_root.entry(root.to_owned()).or_default();
        if set.contains(&path) {
            return Ok(false);
        }
        let add_bytes = Self::entry_bytes(&path);
        if self.total_count >= MAX_RECORDS || self.total_bytes + add_bytes > 64 * MIB as usize {
            return Err(());
        }
        set.insert(path);
        self.total_count += 1;
        self.total_bytes += add_bytes;
        Ok(true)
    }

    fn get(&self, root: &str) -> Option<&HashSet<PathBuf>> {
        self.by_root.get(root)
    }

    fn prune_within(&mut self, root: &str, deleted_path: &Path) {
        if let Some(set) = self.by_root.get_mut(root) {
            let mut removed_count = 0usize;
            let mut removed_bytes = 0usize;
            set.retain(|p| {
                if policy::within(p, deleted_path) {
                    removed_count += 1;
                    removed_bytes += Self::entry_bytes(p);
                    false
                } else {
                    true
                }
            });
            self.total_count = self.total_count.saturating_sub(removed_count);
            self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
        }
    }

    fn prune_instance(&mut self, root: &str, instance: &Path) {
        if let Some(set) = self.by_root.get_mut(root) {
            let target = policy::normalized(instance);
            let mut removed_count = 0usize;
            let mut removed_bytes = 0usize;
            set.retain(|p| {
                if policy::normalized(p) == target {
                    removed_count += 1;
                    removed_bytes += Self::entry_bytes(p);
                    false
                } else {
                    true
                }
            });
            self.total_count = self.total_count.saturating_sub(removed_count);
            self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
        }
    }

    fn prune_unseen(&mut self, root: &str, seen_instances: &HashSet<String>) {
        if let Some(set) = self.by_root.get_mut(root) {
            let mut removed_count = 0usize;
            let mut removed_bytes = 0usize;
            set.retain(|p| {
                if seen_instances.contains(&policy::normalized(p)) {
                    true
                } else {
                    removed_count += 1;
                    removed_bytes += Self::entry_bytes(p);
                    false
                }
            });
            self.total_count = self.total_count.saturating_sub(removed_count);
            self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
        }
    }
}

#[derive(Default)]
struct KnownInstancePass {
    seen: HashSet<String>,
    refused: bool,
}

impl KnownInstancePass {
    fn observe(&mut self, known: &mut KnownInstances, root: &str, path: &Path) -> bool {
        self.seen.insert(policy::normalized(path));
        let accepted = known.insert(root, path.to_owned()).is_ok();
        self.refused |= !accepted;
        accepted
    }

    fn finish(
        &self,
        known: &mut KnownInstances,
        job: &Job,
        complete: bool,
        current_epoch: u64,
        other_admission_failed: bool,
        worker_failure: Option<FailureClass>,
    ) -> bool {
        let authoritative = complete && job.epoch == current_epoch && !other_admission_failed;
        let job_ok = authoritative && !self.refused;
        // A complete pass blocked only by the known-instance bound can reclaim
        // absent membership. It still owes the refused units, so the engine
        // sweep and freshness wait for a successful pass.
        if job.reconcile && authoritative && (!self.refused || worker_failure.is_none()) {
            known.prune_unseen(&job.root, &self.seen);
        }
        job_ok
    }
}

fn is_transient_gap(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    if lower.contains("budget deferred") {
        return true;
    }
    if lower.contains("outside")
        || lower.contains("non-unicode")
        || lower.contains("escaped")
        || lower.contains("junction")
        || lower.contains("symlink")
        || lower.contains("exclusion")
        || lower.contains("missing/unresolvable")
        || lower.contains("ledger not read")
        || lower.contains("unfiltered")
        || lower.contains("parse failure")
        || lower.contains("invalid utf-8")
        || lower.contains("parent instance")
        || lower.contains("hardlink alias")
        || lower.contains("cap")
        || lower.contains("bound")
        || lower.contains("exceed")
        || lower.contains("exhausted")
        || lower.contains("guard")
        || lower.contains("8 mib")
    {
        return false;
    }
    lower.contains("rewritten")
        || lower.contains("changed during")
        || lower.contains("changed between")
        || lower.contains("retry")
        || lower.contains("unavailable")
        || lower.contains("timed out")
        || lower.contains("timeout")
}

const MAX_PENDING: usize = 4096;

#[derive(Clone, Copy)]
enum Schedule {
    Changed,
    FollowUp,
    Retry { due: Instant, attempts: u32 },
}

// Keep the original authorized path for dispatch. The key only removes the
// transport spelling differences between inventory and collector frames.
#[derive(Default)]
struct Pending {
    paths: HashMap<String, (PathBuf, Schedule)>,
}

impl Pending {
    fn changed(&mut self, path: PathBuf) {
        let long = long_spelling(&path);
        self.paths.remove(&path_spelling::cli_path(&path));
        self.paths
            .insert(path_spelling::cli_path(&long), (path, Schedule::Changed));
    }

    // Derived work (e.g. an alias rescan) must not reset a pending timer.
    fn follow_up(&mut self, path: PathBuf, status: &mut RootStatus) {
        let key = path_spelling::cli_path(&path);
        if self.paths.len() < MAX_PENDING {
            self.paths.entry(key).or_insert((path, Schedule::FollowUp));
        } else if !self.paths.contains_key(&key) {
            status.coverage_debt = true;
        }
    }

    fn ready(&self, now: Instant) -> bool {
        self.paths
            .values()
            .any(|(_, wait)| !matches!(wait, Schedule::Retry { due, .. } if *due > now))
    }

    fn take_ready(&mut self, now: Instant, pass: &mut ScopedPass) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        self.paths.retain(|key, (path, wait)| {
            if let Schedule::Retry { due, attempts } = wait {
                if *due > now {
                    return true;
                }
                pass.attempts.insert(key.clone(), *attempts);
            }
            paths.push(std::mem::take(path));
            false
        });
        paths
    }
}

#[derive(Default)]
struct ChunkScope {
    // Only paths actually sent to this ticket can become new read targets.
    inputs: HashMap<String, PathBuf>,
    typed: Option<FailureClass>,
    gap: bool,
    active: bool,
    ambiguous: bool,
}

#[derive(Default)]
struct ScopedPass {
    attempts: HashMap<String, u32>,
    chunk: ChunkScope,
    failed: std::collections::BTreeMap<String, (PathBuf, FailureClass)>,
    bytes: usize,
    unresolved: bool,
}

fn gap_class(reason: &str) -> FailureClass {
    if is_transient_gap(reason) {
        FailureClass::Transient
    } else {
        FailureClass::Permanent
    }
}

impl ScopedPass {
    fn begin_chunk(&mut self, paths: Vec<PathBuf>) {
        self.chunk = ChunkScope {
            active: true,
            inputs: paths
                .into_iter()
                .map(|p| (path_spelling::cli_path(&p), p))
                .collect(),
            ..Default::default()
        };
    }

    fn fail(&mut self, path: PathBuf, class: FailureClass) {
        let key = path_spelling::cli_path(&path);
        if let Some((_, current)) = self.failed.get_mut(&key) {
            *current = FailureClass::strongest(Some(*current), class);
            return;
        }
        let cost = key.len() + path.as_os_str().len();
        if self.failed.len() >= MAX_PENDING || self.bytes + cost > MAX_PARKED_BYTES {
            self.unresolved = true;
            return;
        }
        self.bytes += cost;
        self.failed.insert(key, (path, class));
    }

    fn observe(&mut self, event: &Event) {
        match event {
            Event::Gap { path, reason } => {
                if HardlinkAliasTracker::parse_alias_winner(reason).is_some() {
                    self.chunk.inputs.remove(path);
                    return;
                }
                if let Some(input) = self.chunk.inputs.get(path) {
                    self.chunk.gap = true;
                    self.fail(input.clone(), gap_class(reason));
                } else if self.chunk.active {
                    // An inventory diagnostic can name a child which was never
                    // submitted. Neither trust that spelling nor retry its parent.
                    self.unresolved = true;
                    self.chunk.ambiguous = true;
                }
            }
            Event::Failed { class, .. } => {
                self.chunk.typed = Some(FailureClass::strongest(self.chunk.typed, *class));
            }
            Event::DeletePath { path } => {
                self.chunk.inputs.remove(path);
            }
            Event::Upsert { record } => {
                if let Locator::Document { path, .. } = &record.locator {
                    self.chunk.inputs.remove(path);
                }
            }
            Event::LedgerVisible { instance, .. } => {
                self.chunk.inputs.remove(instance);
            }
            Event::Done { complete, .. } => {
                if !complete && !self.chunk.gap && self.chunk.typed.is_none() {
                    self.unresolved = true;
                }
                self.chunk.gap = false;
            }
            _ => {}
        }
    }

    fn end_chunk(&mut self, exit: Option<FailureClass>) {
        let chunk = std::mem::take(&mut self.chunk);
        // Failed is the collector's typed cause. A generic nonzero exit
        // accompanying that frame is not an independent permanent failure.
        if let Some(class) = chunk.typed.or(exit) {
            if chunk.ambiguous {
                return;
            }
            if chunk.inputs.is_empty() {
                self.unresolved = true;
            }
            for (key, path) in chunk.inputs {
                if !self.failed.contains_key(&key) || chunk.typed == Some(FailureClass::Permanent) {
                    self.fail(path, class);
                }
            }
        }
    }

    fn finish(
        self,
        j: &Job,
        s: &mut RootStatus,
        pending: &mut Pending,
        deleted: &HashSet<String>,
        job_ok: bool,
        repair_pending: bool,
        stopped: bool,
        now: Instant,
    ) {
        if job_ok {
            s.generation += 1;
            s.last_success_ms = now_ms();
            if !j.reconcile {
                for p in &j.paths {
                    unpark_spellings(s, p);
                }
            }
        } else if !stopped {
            if j.reconcile || j.full || repair_pending || self.unresolved || self.failed.is_empty()
            {
                s.coverage_debt = true;
            }
            if !j.reconcile && !j.full && !repair_pending {
                for (key, (path, class)) in &self.failed {
                    if pending
                        .paths
                        .get(key)
                        .is_some_and(|(_, schedule)| matches!(schedule, Schedule::FollowUp))
                    {
                        pending.paths.remove(key);
                    }
                    if deleted.contains(&path_spelling::normalized(path)) {
                        continue;
                    }
                    let attempts = self.attempts.get(key).copied().unwrap_or_default();
                    match end_disposition(false, false, Some(*class), attempts) {
                        EndDisposition::Requeue {
                            delay,
                            counts_attempt,
                        } => {
                            // A newer notification already owns the next attempt.
                            // It supersedes a timer, but only recovery clears a parked path.
                            if matches!(pending.paths.get(key), Some((_, Schedule::Changed))) {
                                continue;
                            }
                            // A retry of a directory would also replay its failed children.
                            // Keep their individual dispositions and retain the missing coverage.
                            let prefix = format!("{}/", key.trim_end_matches('/'));
                            let parked_prefix = prefix.to_lowercase();
                            if pending.paths.len() >= MAX_PENDING
                                || self
                                    .failed
                                    .range(prefix.clone()..)
                                    .next()
                                    .is_some_and(|(k, _)| k.starts_with(&prefix))
                                || s.parked_paths
                                    .range(parked_prefix.clone()..)
                                    .next()
                                    .is_some_and(|(k, _)| k.starts_with(&parked_prefix))
                            {
                                s.coverage_debt = true;
                                continue;
                            }
                            let retry = Schedule::Retry {
                                due: now + delay,
                                attempts: attempts + u32::from(counts_attempt),
                            };
                            pending.paths.insert(key.clone(), (path.clone(), retry));
                        }
                        EndDisposition::Park => {
                            park_failed_paths(s, std::slice::from_ref(path), deleted)
                        }
                        _ => unreachable!(),
                    }
                }
            }
        }
        s.queued = !pending.paths.is_empty() || repair_pending;
        s.stale = !job_ok
            || s.queued
            || !s.gaps.is_empty()
            || s.has_parked()
            || s.coverage_debt
            || !s.watching;
        s.gate = if s.stale {
            "stale: inspect gaps/queued"
        } else {
            "idle; gate checked before next source read"
        }
        .into();
    }
}

fn select_next_root(
    roots: &[Root],
    next_idx: &mut usize,
    initial: &HashSet<String>,
    reconcile: &HashSet<String>,
    pending: &HashMap<String, Pending>,
    now: Instant,
) -> Option<String> {
    if roots.is_empty() {
        return None;
    }
    let n = roots.len();
    let pick = |start: usize, pred: &dyn Fn(&str) -> bool| -> Option<(usize, String)> {
        for offset in 0..n {
            let idx = (start + offset) % n;
            let id = &roots[idx].id;
            if pred(id) {
                return Some((idx, id.clone()));
            }
        }
        None
    };
    let chosen = pick(*next_idx, &|id| initial.contains(id))
        .or_else(|| pick(*next_idx, &|id| reconcile.contains(id)))
        .or_else(|| pick(*next_idx, &|id| pending.get(id).is_some_and(|p| p.ready(now))));
    if let Some((idx, id)) = chosen {
        *next_idx = (idx + 1) % n;
        Some(id)
    } else {
        None
    }
}

#[derive(Default)]
struct HardlinkAliasTracker {
    by_root: HashMap<String, HashMap<String, HashSet<PathBuf>>>,
}

impl HardlinkAliasTracker {
    const MAX_PER_ROOT: usize = 4096;

    fn parse_alias_winner(reason: &str) -> Option<&str> {
        reason
            .strip_prefix("hardlink alias of ")
            .and_then(|rest| rest.strip_suffix("; content deduplicated"))
    }

    fn record_from_gap(&mut self, root: &str, alias_path: &str, reason: &str) {
        let Some(winner) = Self::parse_alias_winner(reason) else {
            return;
        };
        let root_map = self.by_root.entry(root.to_owned()).or_default();
        let total: usize = root_map.values().map(HashSet::len).sum();
        if total >= Self::MAX_PER_ROOT {
            return;
        }
        let key = path_spelling::normalized(Path::new(winner));
        root_map
            .entry(key)
            .or_default()
            .insert(PathBuf::from(alias_path));
    }

    fn clear_root(&mut self, root: &str) {
        self.by_root.remove(root);
    }

    fn take_surviving_for_deleted_path(&mut self, root: &str, deleted_path: &Path) -> Vec<PathBuf> {
        let Some(root_map) = self.by_root.get_mut(root) else {
            return Vec::new();
        };
        let matching_winners: Vec<String> = root_map
            .keys()
            .filter(|winner| policy::within(Path::new(winner.as_str()), deleted_path))
            .cloned()
            .collect();
        let mut out = Vec::new();
        for winner in matching_winners {
            if let Some(aliases) = root_map.remove(&winner) {
                for alias in aliases {
                    if !policy::within(&alias, deleted_path) {
                        out.push(alias);
                    }
                }
            }
        }
        // Also prune deleted_path if it was itself tracked as an alias of another winner.
        for aliases in root_map.values_mut() {
            aliases.retain(|alias| !policy::within(alias, deleted_path));
        }
        root_map.retain(|_, aliases| !aliases.is_empty());
        out.sort();
        out.dedup();
        out
    }

    fn take_surviving_for_source_id(&mut self, root: &str, source_id: &str) -> Vec<PathBuf> {
        let Some(norm_path) = source_id.strip_prefix("document:") else {
            return Vec::new();
        };
        let Some(root_map) = self.by_root.get_mut(root) else {
            return Vec::new();
        };
        let mut out: Vec<PathBuf> = root_map
            .remove(norm_path)
            .map(|s| s.into_iter().collect())
            .unwrap_or_default();
        out.sort();
        out.dedup();
        out
    }
}

fn handle_query_request(
    engine: &Engine,
    args: &Value,
    statuses: &HashMap<String, RootStatus>,
) -> Result<Value> {
    let obj = args.as_object().ok_or("query args must be object")?;
    let text = obj
        .get("text")
        .and_then(Value::as_str)
        .ok_or("query text required")?;
    let kind = match obj.get("kind") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return Err("query kind must be string or null".into()),
    };
    let root = match obj.get("root") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            if !statuses.contains_key(s.as_str()) {
                return Err("unknown root".into());
            }
            Some(s.as_str())
        }
        Some(_) => return Err("query root must be string or null".into()),
    };
    let view = match obj.get("view") {
        None | Some(Value::Null) => "index",
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return Err("query view must be string or null".into()),
    };
    let limit = match obj.get("limit") {
        None | Some(Value::Null) => 20usize,
        Some(Value::Number(n)) => {
            let v = n.as_u64().ok_or("query limit must be positive integer")?;
            usize::try_from(v).map_err(|_| "query limit out of range")?
        }
        Some(_) => return Err("query limit must be positive integer".into()),
    };
    let mut res = engine.query(text, kind, root, view, limit, statuses)?;
    if let Some(map) = res.as_object_mut() {
        map.insert(
            "filters".into(),
            json!({"kind": kind, "root": root, "view": view, "limit": limit}),
        );
    }
    Ok(res)
}

pub fn serve(c: Config, config_path: PathBuf, state_path: PathBuf) -> Result<()> {
    serve_with_engine(c, config_path, state_path, Engine::new)
}

fn serve_with_engine<F>(
    c: Config,
    _config_path: PathBuf,
    state_path: PathBuf,
    build_engine: F,
) -> Result<()>
where
    F: FnOnce(u64) -> Result<Engine>,
{
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let state = State {
        address: listener.local_addr()?.to_string(),
        capability: windows::capability()?,
        pid: std::process::id(),
        protocol: 1,
    };
    let mut engine = build_engine(c.retained_text_bytes)?;
    let stop = Arc::new(AtomicBool::new(false));
    let (mut watches, watch_failures) = start_root_watches(&c, &stop, 64);
    let mut statuses: HashMap<String, RootStatus> = HashMap::new();
    for root in &c.roots {
        let mut s = RootStatus {
            stale: true,
            queued: true,
            gate: "initial collection queued".into(),
            watching: watches.iter().any(|(id, _, _)| *id == root.id),
            ..Default::default()
        };
        for (_, e) in watch_failures.iter().filter(|(id, _)| *id == root.id) {
            bounded_push(&mut s.gaps, format!("watch unavailable: {e}"));
        }
        statuses.insert(root.id.clone(), s);
    }
    let (jobs, job_rx) = mpsc::sync_channel(16);
    let (worker_tx, worker_rx) = mpsc::sync_channel(8);
    let worker_c = c.clone();
    let worker_stop = stop.clone();
    #[cfg(all(test, windows))]
    let mut trial = cross_root::TRIAL.take();
    #[cfg(all(test, windows))]
    let collector = trial.as_ref().map(|t| t.collector.clone());
    let worker = match std::thread::Builder::new().spawn(move || {
        #[cfg(all(test, windows))]
        cross_root::COLLECTOR.set(collector);
        run_worker(worker_c, job_rx, worker_tx, worker_stop)
    }) {
        Ok(handle) => handle,
        Err(e) => {
            stop.store(true, Ordering::Relaxed);
            for (_, w, _) in &mut watches {
                w.join();
            }
            return Err(e.into());
        }
    };
    let mut epochs: HashMap<String, u64> = c.roots.iter().map(|r| (r.id.clone(), 0)).collect();
    let mut known_instances = KnownInstances::default();
    let mut hardlink_aliases = HardlinkAliasTracker::default();
    let mut pending: HashMap<String, Pending> = HashMap::new();
    let mut scoped = ScopedPass::default();
    let mut reconcile = HashSet::new();
    let mut initial: HashSet<String> = c.roots.iter().map(|r| r.id.clone()).collect();
    let mut next_root_idx: usize = 0;
    let mut in_flight: Option<Job> = None;
    let mut seen = HashSet::new();
    let mut instance_pass = KnownInstancePass::default();
    let mut deleted_in_job: HashSet<String> = HashSet::new();
    // Metadata-only entries the in-flight reconcile has not yet re-observed.
    let mut metadata_prior: Vec<MetadataOnly> = Vec::new();
    // Whether the in-flight job could not list a metadata-only entry.
    let mut metadata_refused = false;
    let mut job_failure_class: Option<FailureClass> = None;
    let mut other_admission_failed = false;
    let mut dirty = false;
    let mut last_publish = Instant::now();
    let mut full_remaining = FULL_CAP;
    let result = (|| -> Result<()> {
        // Publish discovery only after listener, RAM index, watches, statuses, and
        // worker are ready so a startup failure never leaves an unready state file.
        write_state(&state_path, &state)?;
        while !stop.load(Ordering::Relaxed) {
            #[cfg(all(test, windows))]
            if let Some(t) = &mut trial {
                let drained = initial.is_empty()
                    && in_flight.is_none()
                    && reconcile.is_empty()
                    && pending.values().all(|p| p.paths.is_empty())
                    && !dirty;
                if t.poll(&mut engine, &statuses, &watches, epochs["b"], drained)? {
                    break;
                }
            }
            for (root, watch, _) in &watches {
                if !watch.alive() {
                    let s = statuses.get_mut(root).unwrap();
                    s.watching = false;
                    s.stale = true;
                    bounded_push(
                        &mut s.gaps,
                        "watch thread ended; explicit restart required".into(),
                    );
                }
                if watch.lost.swap(false, Ordering::Relaxed) {
                    #[cfg(all(test, windows))]
                    if let Some(t) = &mut trial {
                        t.loss(root, "watch lost");
                    }
                    mark_change(statuses.get_mut(root).unwrap(), true);
                    *epochs.get_mut(root).unwrap() += 1;
                    if revoke_ledgers(&mut engine, root) {
                        dirty = true;
                    }
                    reconcile.insert(root.clone());
                }
            }
            let mut changes = Vec::new();
            let mut ledger_state = HashMap::new();
            for (_, _, rx) in &watches {
                while let Ok(change) = rx.try_recv() {
                    changes.push(change);
                }
            }
            for Change {
                root,
                paths,
                overflow,
            } in changes
            {
                let mut valid_paths = Vec::new();
                for p in paths {
                    if !policy::watch_path(&p, &c) {
                        continue;
                    }
                    if p.to_str().is_none() {
                        let s = statuses.get_mut(&root).unwrap();
                        s.stale = true;
                        bounded_push(
                            &mut s.gaps,
                            format!("{}: non-unicode path name", path_spelling::cli_path(&p)),
                        );
                        continue;
                    }
                    if policy::watch_event(&p, &c) || !p.exists() {
                        valid_paths.push(p);
                    }
                }
                let paths = valid_paths;
                if !overflow && paths.is_empty() {
                    continue;
                }
                #[cfg(all(test, windows))]
                if let Some(t) = &mut trial {
                    t.change(&root, &paths, overflow);
                }
                mark_change(statuses.get_mut(&root).unwrap(), overflow);
                let revoke = overflow
                    || paths
                        .iter()
                        .any(|p| {
                            ledger_relevant_change(
                                p,
                                &root,
                                &engine,
                                &known_instances,
                                &mut ledger_state,
                            )
                        });
                let set = pending.entry(root.clone()).or_default();
                let s = statuses.get_mut(&root).unwrap();
                let mut lost = overflow;
                if revoke {
                    *epochs.get_mut(&root).unwrap() += 1;
                    if revoke_ledgers(&mut engine, &root) {
                        dirty = true;
                    }
                    // Revalidation does not renew the retry budget of a known instance.
                    if let Some(known) = known_instances.get(&root) {
                        for path in known {
                            let key = path_spelling::cli_path(path);
                            if !set.paths.contains_key(&key)
                                && !s.parked_paths.contains_key(&path_spelling::normalized(path))
                            {
                                if set.paths.len() == MAX_PENDING {
                                    lost = true;
                                    break;
                                }
                                set.paths.insert(key, (path.clone(), Schedule::FollowUp));
                            }
                        }
                    }
                }
                if lost || set.paths.len() + paths.len() > MAX_PENDING {
                    #[cfg(all(test, windows))]
                    if let Some(t) = &mut trial {
                        t.loss(&root, "pending overflow or repair");
                    }
                    set.paths.clear();
                    s.coverage_debt = true;
                    reconcile.insert(root);
                } else {
                    for path in paths {
                        set.changed(path);
                    }
                }
            }
            while let Ok(message) = worker_rx.try_recv() {
                #[cfg(all(test, windows))]
                if let Some(t) = &mut trial {
                    t.message(&message, in_flight.as_ref(), &engine);
                }
                if let Worker::Event(_, _, event) = &message {
                    if in_flight.as_ref().is_some_and(|j| !j.reconcile) {
                        scoped.observe(event);
                    }
                }
                match message {
                    Worker::Gate(root, gate) => statuses.get_mut(&root).unwrap().gate = gate,
                    Worker::Start(j) => {
                        if j.reconcile && revoke_ledgers(&mut engine, &j.root) {
                            dirty = true;
                        }
                        seen.clear();
                        instance_pass.seen.clear();
                        instance_pass.refused = false;
                        deleted_in_job.clear();
                        job_failure_class = None;
                        other_admission_failed = false;
                        statuses.get_mut(&j.root).unwrap().gaps.clear();
                        statuses.get_mut(&j.root).unwrap().bytes_read = 0;
                        statuses.get_mut(&j.root).unwrap().logical_bytes_incomplete = false;
                        statuses.get_mut(&j.root).unwrap().process_read_bytes = 0;
                        statuses.get_mut(&j.root).unwrap().collector_cpu_seconds = 0.;
                        metadata_prior.clear();
                        metadata_refused = false;
                        if j.reconcile {
                            metadata_prior =
                                std::mem::take(&mut statuses.get_mut(&j.root).unwrap().metadata_only);
                            hardlink_aliases.clear_root(&j.root);
                        }
                    }
                    Worker::ChunkStart(paths) => scoped.begin_chunk(paths),
                    Worker::ChunkEnd(exit) => scoped.end_chunk(exit),
                    Worker::Uncovered => scoped.unresolved = true,
                    Worker::Refused(path) => scoped.fail(path, FailureClass::Permanent),
                    Worker::Event(root, epoch, e) => match e {
                        Event::Upsert { record } => {
                            if record.kind == "ledger" && !record.instance.is_empty() {
                                let path = PathBuf::from(&record.instance);
                                if !instance_pass.observe(&mut known_instances, &root, &path) {
                                    bounded_push(
                                        &mut statuses.get_mut(&root).unwrap().gaps,
                                        "known instance metadata bound".into(),
                                    );
                                    continue;
                                }
                                if epoch != epochs[&root] {
                                    pending.entry(root.clone()).or_default().follow_up(
                                        path,
                                        statuses.get_mut(&root).unwrap(),
                                    );
                                    statuses.get_mut(&root).unwrap().queued = true;
                                }
                            }
                            seen.insert(record.source_id.clone());
                            if windows::memory() > c.process_memory_bytes {
                                other_admission_failed = true;
                                bounded_push(
                                    &mut statuses.get_mut(&root).unwrap().gaps,
                                    "process RAM guard; admission stopped".into(),
                                );
                            } else {
                                match upsert_visible(&mut engine, record, epoch, epochs[&root]) {
                                    Ok(changed) => dirty |= changed,
                                    Err(e) => {
                                        other_admission_failed = true;
                                        bounded_push(
                                            &mut statuses.get_mut(&root).unwrap().gaps,
                                            e.to_string(),
                                        );
                                    }
                                }
                            }
                        }
                        Event::Delete { source_id, view } => {
                            if in_flight.as_ref().is_some_and(|j| j.reconcile) {
                                continue;
                            }
                            let surviving =
                                hardlink_aliases.take_surviving_for_source_id(&root, &source_id);
                            engine.delete(&source_id, &view);
                            dirty = true;
                            for alias in surviving {
                                if alias.exists() && policy::watch_event(&alias, &c) {
                                    pending.entry(root.clone()).or_default().follow_up(
                                        alias.clone(),
                                        statuses.get_mut(&root).unwrap(),
                                    );
                                    let s = statuses.get_mut(&root).unwrap();
                                    s.queued = true;
                                    s.stale = true;
                                    bounded_push(
                                        &mut s.gaps,
                                        format!(
                                            "{}: hardlink winner removed; alias queued for re-admission",
                                            path_spelling::cli_path(&alias)
                                        ),
                                    );
                                }
                            }
                        }
                        Event::DeletePath { path } => {
                            if in_flight.as_ref().is_some_and(|j| j.reconcile) {
                                // Records unseen by a reconcile are removed only when it
                                // completes; a confirmed absence still leaves metadata now.
                                forget_deleted_metadata(
                                    statuses.get_mut(&root).unwrap(),
                                    &mut metadata_prior,
                                    Path::new(&path),
                                );
                                continue;
                            }
                            let candidates = deletion_candidates(&statuses[&root]);
                            let resolved = match c.roots.iter().find(|r| r.id == root) {
                                Some(r) => {
                                    deleted_spellings(&engine, &root, &r.path, &path, &candidates)
                                }
                                None => ResolvedDeletion {
                                    spellings: vec![path],
                                    unverified: vec![],
                                },
                            };
                            // An entry whose absence cannot be confirmed keeps its content
                            // and is rescanned rather than removed.
                            for child in &resolved.unverified {
                                pending.entry(root.clone()).or_default().follow_up(
                                    child.clone(),
                                    statuses.get_mut(&root).unwrap(),
                                );
                                let s = statuses.get_mut(&root).unwrap();
                                s.queued = true;
                                s.stale = true;
                                bounded_push(
                                    &mut s.gaps,
                                    format!(
                                        "{}: deletion not verified; queued for rescan",
                                        path_spelling::cli_path(child)
                                    ),
                                );
                            }
                            let spellings = resolved.spellings;
                            settle_deleted_parked(
                                statuses.get_mut(&root).unwrap(),
                                &spellings,
                                &mut deleted_in_job,
                            );
                            for path in spellings {
                                let surviving = hardlink_aliases
                                    .take_surviving_for_deleted_path(&root, Path::new(&path));
                                known_instances.prune_within(&root, Path::new(&path));
                                forget_deleted_metadata(
                                    statuses.get_mut(&root).unwrap(),
                                    &mut metadata_prior,
                                    Path::new(&path),
                                );
                                let remove: Vec<_> = engine
                                    .records
                                    .values()
                                    .filter(|r| match &r.locator {
                                        Locator::Document { path: p, .. }
                                        | Locator::Ledger { ledger: p, .. } => {
                                            policy::within(Path::new(p), Path::new(&path))
                                                || (!r.instance.is_empty()
                                                    && policy::within(
                                                        Path::new(&r.instance),
                                                        Path::new(&path),
                                                    ))
                                        }
                                        _ => false,
                                    })
                                    .map(|r| r.source_id.clone())
                                    .collect();
                                for id in remove {
                                    engine.delete(&id, "index");
                                    dirty = true;
                                }
                                for alias in surviving {
                                    if alias.exists() && policy::watch_event(&alias, &c) {
                                        pending.entry(root.clone()).or_default().follow_up(
                                            alias.clone(),
                                            statuses.get_mut(&root).unwrap(),
                                        );
                                        let s = statuses.get_mut(&root).unwrap();
                                        s.queued = true;
                                        s.stale = true;
                                        bounded_push(
                                            &mut s.gaps,
                                            format!(
                                                "{}: hardlink winner removed; alias queued for re-admission",
                                                path_spelling::cli_path(&alias)
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                        Event::Seen { source_id } => {
                            seen.insert(source_id);
                        }
                        Event::LedgerInvalidated { instance } => {
                            if epoch != epochs[&root] {
                                continue;
                            }
                            if !Path::new(&instance).exists() {
                                known_instances.prune_instance(&root, Path::new(&instance));
                            }
                            let remove: Vec<_> = engine
                                .records
                                .values()
                                .filter(|r| {
                                    !r.instance.is_empty()
                                        && policy::normalized(Path::new(&r.instance))
                                            == policy::normalized(Path::new(&instance))
                                })
                                .map(|r| r.source_id.clone())
                                .collect();
                            for id in remove {
                                engine.delete(&id, "index");
                                dirty = true;
                            }
                        }
                        Event::LedgerVisible {
                            ledger,
                            source_ids,
                            instance,
                        } => {
                            // Like a metadata observation, the confirmed admission applies
                            // whatever the epoch and during a reconcile.
                            retire_admitted_instance(
                                statuses.get_mut(&root).unwrap(),
                                &mut metadata_prior,
                                instance,
                            );
                            if epoch != epochs[&root] {
                                continue;
                            }
                            if in_flight.as_ref().is_some_and(|j| j.reconcile) {
                                continue;
                            }
                            let visible: HashSet<_> = source_ids.into_iter().collect();
                            let remove: Vec<_> = engine
                                .records
                                .values()
                                .filter(|r| match &r.locator {
                                    Locator::Ledger { ledger: old, .. } => {
                                        policy::normalized(Path::new(old))
                                            == policy::normalized(Path::new(&ledger))
                                            && !visible.contains(&r.source_id)
                                    }
                                    _ => false,
                                })
                                .map(|r| r.source_id.clone())
                                .collect();
                            for id in remove {
                                engine.delete(&id, "index");
                                dirty = true;
                            }
                        }
                        Event::Metadata {
                            path,
                            size,
                            modified,
                        } => {
                            if !observe_metadata(
                                statuses.get_mut(&root).unwrap(),
                                &mut metadata_prior,
                                MetadataOnly {
                                    path: metadata_spelling(path),
                                    size,
                                    modified,
                                },
                            ) {
                                metadata_refused = true;
                            }
                        }
                        Event::Gap { path, reason } => {
                            hardlink_aliases.record_from_gap(&root, &path, &reason);
                            if is_transient_gap(&reason) {
                                job_failure_class = Some(FailureClass::strongest(
                                    job_failure_class,
                                    FailureClass::Transient,
                                ));
                            }
                            bounded_push(
                                &mut statuses.get_mut(&root).unwrap().gaps,
                                format!("{path}: {reason}"),
                            );
                        }
                        Event::Failed {
                            root,
                            class,
                            code,
                        } => {
                            job_failure_class =
                                Some(FailureClass::strongest(job_failure_class, class));
                            bounded_push(
                                &mut statuses.get_mut(&root).unwrap().gaps,
                                format!("{root}: [{class:?}] {code}"),
                            );
                        }
                        Event::Inventory { .. } => {
                            return Err("unexpected inventory control event".into())
                        }
                        Event::Done {
                            root, bytes_read, ..
                        } => statuses.get_mut(&root).unwrap().bytes_read += bytes_read,
                    },
                    Worker::PartialLogical(root, partial_bytes) => {
                        let s = statuses.get_mut(&root).unwrap();
                        s.bytes_read = s.bytes_read.saturating_add(partial_bytes);
                        s.logical_bytes_incomplete = true;
                    }
                    Worker::Usage(root, u) => {
                        let s = statuses.get_mut(&root).unwrap();
                        s.process_read_bytes += u.read_bytes;
                        s.collector_cpu_seconds += u.cpu_seconds;
                        s.collector_peak_commit_bytes =
                            s.collector_peak_commit_bytes.max(u.peak_commit_bytes);
                    }
                    Worker::End(j, complete) => {
                        let job_ok = instance_pass.finish(
                            &mut known_instances,
                            &j,
                            complete,
                            epochs[&j.root],
                            other_admission_failed,
                            job_failure_class,
                        );
                        let job_ok = job_ok
                            && scoped.failed.is_empty()
                            && !scoped.unresolved;
                        if j.full {
                            full_remaining = full_remaining.saturating_sub(
                                statuses[&j.root]
                                    .process_read_bytes
                                    .max(statuses[&j.root].bytes_read),
                            );
                        }
                        if j.reconcile {
                            let remove = unseen_sources(&engine, &j.root, &seen, job_ok);
                            for id in remove {
                                engine.delete(&id, "index");
                                dirty = true;
                            }
                        }
                        if dirty {
                            engine.publish()?;
                            dirty = false;
                            last_publish = Instant::now();
                        }
                        #[cfg(all(test, windows))]
                        if let Some(t) = &mut trial {
                            t.end(&j, job_ok, &engine, &statuses)?;
                        }
                        let s = statuses.get_mut(&j.root).unwrap();
                        if j.reconcile && !job_ok {
                            restore_unrefreshed_metadata(s, std::mem::take(&mut metadata_prior));
                        }
                        metadata_prior.clear();
                        if job_ok && j.reconcile {
                            settle_reconcile_coverage(s, metadata_refused);
                        }
                        if instance_pass.refused || other_admission_failed {
                            s.coverage_debt = true;
                        }
                        std::mem::take(&mut scoped).finish(
                            &j,
                            s,
                            pending.entry(j.root.clone()).or_default(),
                            &deleted_in_job,
                            job_ok,
                            reconcile.contains(&j.root),
                            stop.load(Ordering::Relaxed),
                            Instant::now(),
                        );
                        in_flight = None;
                    }
                }
            }
            if dirty && last_publish.elapsed() > Duration::from_millis(500) {
                engine.publish()?;
                dirty = false;
                last_publish = Instant::now();
            }
            if in_flight.is_none() {
                let now = Instant::now();
                let root = select_next_root(
                    &c.roots,
                    &mut next_root_idx,
                    &initial,
                    &reconcile,
                    &pending,
                    now,
                );
                if let Some(root) = root {
                    let full = initial.remove(&root);
                    let repair = reconcile.remove(&root) || full;
                    let paths = if repair {
                        pending.remove(&root);
                        vec![]
                    } else {
                        pending.get_mut(&root).unwrap().take_ready(now, &mut scoped)
                    };
                    let j = Job {
                        root: root.clone(),
                        full,
                        reconcile: repair,
                        paths,
                        byte_cap: if full { full_remaining } else { SCOPED_CAP },
                        epoch: epochs[&root],
                    };
                    jobs.send(j.clone())?;
                    #[cfg(all(test, windows))]
                    if let Some(t) = &mut trial {
                        t.dispatch(&j);
                    }
                    in_flight = Some(j);
                    statuses.get_mut(&root).unwrap().queued = true;
                }
            }
            match listener.accept() {
                Ok((mut stream, peer)) => {
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    // Listener polling and per-connection reads use different modes.
                    if stream.set_nonblocking(false).is_err() {
                        continue;
                    }
                    let response=(||->Result<Value>{
                        let line=wire::read_json_line_deadline(&mut stream,MAX_WIRE,Duration::from_secs(1))?.ok_or("empty request")?;let request:Request=serde_json::from_slice(&line)?;if !authorized(&request.capability,&state.capability){return Err("unauthorized".into());}
                        match request.command.as_str() {
                            "query"=>handle_query_request(&engine,&request.args,&statuses),
                            "status"=>{let mut value=json!({"roots":statuses,"records":engine.records.len(),"retained_text_bytes":engine.text_bytes,"process_memory_bytes":windows::memory(),"process_memory_guard":c.process_memory_bytes,"freshness_target_ms":5000,"freshness_condition":"conditional target only; elapsed freshness includes all gate/queue/chunk delays; stable admitted <=8MiB; no repair ahead","storage":"memory-only","pid":state.pid});value.as_object_mut().unwrap().extend(health(&c.roots,&statuses).as_object().unwrap().clone());Ok(value)},
                            "stop"=>{stop.store(true,Ordering::Relaxed);Ok(json!({"stopping":true,"pid":state.pid}))},
                            "reconcile"=>{let root=request.args["root"].as_str().ok_or("root required")?;*epochs.get_mut(root).ok_or("unknown root")?+=1;if revoke_ledgers(&mut engine,root){dirty=true;}let s=statuses.get_mut(root).ok_or("unknown root")?;mark_change(s,false);reconcile.insert(root.to_owned());Ok(json!({"queued":true,"root":root}))},
                            "ingest"=>{
                                let event:Event=serde_json::from_value(request.args)?;
                                match event {
                                    Event::Upsert{mut record}=>{
                                        admit_neutral_upsert(&mut record,&c,&statuses)?;
                                        if windows::memory()>c.process_memory_bytes{
                                            return Err("process memory guard".into());
                                        }
                                        engine.upsert_and_publish(record)?;
                                    },
                                    Event::Delete{source_id,view}=>{
                                        if view!="index"{
                                            return Err("view must be index".into());
                                        }
                                        if source_id.starts_with("ledger:") || source_id.starts_with("document:") {
                                            return Err("neutral delete cannot remove collector-owned namespaces".into());
                                        }
                                        engine.delete_and_publish(&source_id,&view)?;
                                    },
                                    _=>return Err("only upsert/delete are neutral public events".into()),
                                }
                                Ok(json!({"accepted":true,"pid":state.pid}))
                            },_=>Err("unknown command".into()),
                        }
                    })().unwrap_or_else(|e|json!({"error":e.to_string()}));
                    if wire::write_json_line_deadline(&mut stream, &response, MAX_WIRE, Duration::from_secs(2)).is_err() {
                        let fallback = json!({"error": "response exceeds wire frame cap"});
                        let _ = wire::write_json_line_deadline(&mut stream, &fallback, MAX_WIRE, Duration::from_millis(500));
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::ConnectionReset
                    ) => {}
                Err(e) => return Err(e.into()),
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    })();
    stop.store(true, Ordering::Relaxed);
    drop(jobs);
    drop(worker_rx);
    let _ = worker.join();
    for (_, w, _) in &mut watches {
        w.join();
    }
    result
}
#[cfg(all(test, windows))]
mod cross_root {
    use super::*;
    use std::{
        cell::{Cell, RefCell},
        sync::Mutex,
        thread,
    };
    use watch::probe::{Counts, Log};

    // Only the thread running this fixture and its own worker opt in.
    thread_local! {
        pub(super) static TRIAL: RefCell<Option<Trial>> = const { RefCell::new(None) };
        pub(super) static COLLECTOR: RefCell<Option<Collector>> = const { RefCell::new(None) };
        static REVOKES: Cell<usize> = const { Cell::new(0) };
    }

    #[derive(Clone)]
    pub(super) struct Collector {
        exe: PathBuf,
        tickets: Arc<Mutex<Vec<(bool, bool)>>>,
    }

    pub(super) fn collector(default: PathBuf) -> PathBuf {
        COLLECTOR.with_borrow(|c| c.as_ref().map_or(default, |c| c.exe.clone()))
    }

    pub(super) fn ticket(j: &Job, inventory: bool, success: bool) {
        if j.root == "b" {
            COLLECTOR.with_borrow(|c| {
                if let Some(c) = c {
                    c.tickets.lock().unwrap().push((inventory, success));
                }
            });
        }
    }

    pub(super) fn revoking(root: &str) {
        if root == "b" {
            REVOKES.set(REVOKES.get() + 1);
        }
    }

    #[derive(Debug, Default)]
    struct Trace {
        losses: Vec<&'static str>,
        changes: usize,
        dispatched: usize,
        started: usize,
        repairs: usize,
        repairs_started: usize,
        ledger_gap: bool,
        chunks: usize,
        completed: usize,
        applied: usize,
        bad_scope: bool,
        frame: Option<(String, String)>,
    }

    pub(super) struct Trial {
        pub(super) collector: Collector,
        loaded: bool,
        churn: PathBuf,
        file: PathBuf,
        marker: String,
        a: Log,
        b: Log,
        start: Instant,
        held: Option<Duration>,
        quiet: Option<Instant>,
        previous: String,
        trace: Trace,
    }

    fn same(paths: &[PathBuf], file: &Path) -> bool {
        paths.len() == 1 && path_spelling::normalized(&paths[0]) == path_spelling::normalized(file)
    }

    fn hits(
        engine: &Engine,
        status: &HashMap<String, RootStatus>,
        kind: &str,
        text: &str,
    ) -> Result<Value> {
        let query = json!({"root":"b", "kind":kind, "text":text});
        Ok(handle_query_request(engine, &query, status)?["hits"].take())
    }

    fn present(engine: &Engine) -> bool {
        engine.records.values().any(|r| {
            r.root == "b"
                && r.kind == "ledger"
                && r.source_id == "ledger:witness"
                && r.revision == "fixed"
        })
    }

    fn intact(engine: &Engine, status: &HashMap<String, RootStatus>) -> Result<bool> {
        let ledger = hits(engine, status, "ledger", "standingprojection")?;
        Ok(ledger[0]["source_id"] == "ledger:witness"
            && ledger[0]["revision"] == "fixed"
            && ledger[0]["locator"]["entry_id"] == "standing"
            && present(engine))
    }

    impl Trial {
        fn counts(&self) -> (Counts, Counts) {
            (*self.a.lock().unwrap(), *self.b.lock().unwrap())
        }

        // Called on the sole consumer thread. The watcher threads continue to
        // send, and no receiver can be drained until this method returns.
        fn hold(&mut self) -> Result<()> {
            let since = Instant::now();
            let deadline = since + Duration::from_secs(12);
            if self.loaded {
                let mut n = 0;
                while self.counts().0.full == 0 && Instant::now() < deadline {
                    fs::write(&self.churn, format!("permitted edit {n}"))?;
                    n += 1;
                    thread::sleep(Duration::from_millis(10));
                }
            }
            thread::sleep(Duration::from_secs(1).saturating_sub(since.elapsed()));
            let (a, b) = self.counts();
            if (self.loaded && (a.sent != 64 || a.full == 0 || a.retained == 0))
                || (!self.loaded && (a.sent != 0 || a.full != 0))
                || b.sent != 0
                || b.full != 0
            {
                return Err(format!("unproven pressure before B: {a:?} {b:?}").into());
            }
            fs::write(&self.file, &self.marker)?;
            // A single overwrite can produce multiple Windows completions.
            // Let that burst settle before the scheduler sees the first one.
            let mut offers = 0;
            let mut last_offer = Instant::now();
            while Instant::now() < deadline {
                let (_, b) = self.counts();
                let now = b.sent + b.full + b.drops + b.disconnected;
                if now != offers {
                    offers = now;
                    last_offer = Instant::now();
                }
                if offers > 0 && last_offer.elapsed() >= Duration::from_millis(250) {
                    self.held = Some(since.elapsed());
                    eprintln!(
                        "loaded={} hold={:?} at B offer {:?}",
                        self.loaded,
                        self.held,
                        self.counts()
                    );
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(format!("no B offer while held: {:?}", self.counts()).into())
        }

        pub(super) fn loss(&mut self, root: &str, cause: &'static str) {
            if root == "b" {
                self.trace.losses.push(cause);
            }
        }

        pub(super) fn change(&mut self, root: &str, paths: &[PathBuf], overflow: bool) {
            if root == "b" {
                self.trace.changes += 1;
                self.trace.bad_scope |= overflow || !same(paths, &self.file);
            }
        }

        fn scoped(&self, j: &Job) -> bool {
            !j.full && !j.reconcile && j.epoch == 0 && same(&j.paths, &self.file)
        }

        pub(super) fn dispatch(&mut self, j: &Job) {
            if j.root == "b" && self.held.is_some() {
                self.trace.dispatched += 1;
                self.trace.repairs += usize::from(j.reconcile);
                self.trace.bad_scope |= !self.scoped(j) || self.trace.changes == 0;
            }
        }

        pub(super) fn message(&mut self, msg: &Worker, job: Option<&Job>, engine: &Engine) {
            if self.held.is_none() {
                return;
            }
            self.trace.ledger_gap |= !present(engine);
            if !job.is_some_and(|j| j.root == "b") {
                return;
            }
            match msg {
                Worker::Start(j) => {
                    self.trace.started += 1;
                    self.trace.repairs_started += usize::from(j.reconcile);
                    self.trace.bad_scope |= j.root != "b" || !self.scoped(j);
                }
                Worker::ChunkStart(paths) => {
                    self.trace.chunks += 1;
                    self.trace.bad_scope |= !same(paths, &self.file);
                }
                Worker::ChunkEnd(exit) => {
                    self.trace.completed += 1;
                    self.trace.bad_scope |= exit.is_some();
                }
                Worker::Event(root, epoch, Event::Upsert { record }) => {
                    self.trace.bad_scope |= root != "b"
                        || *epoch != 0
                        || record.root != "b"
                        || record.kind != "document"
                        || record.text != self.marker
                        || self.trace.chunks != 2
                        || self.trace.completed != 1
                        || record.revision == self.previous
                        || self.trace.frame.is_some();
                    self.trace.frame = Some((record.source_id.clone(), record.revision.clone()));
                }
                _ => {}
            }
        }

        pub(super) fn end(
            &mut self,
            j: &Job,
            ok: bool,
            engine: &Engine,
            statuses: &HashMap<String, RootStatus>,
        ) -> Result<()> {
            if self.held.is_none() || j.root != "b" {
                return Ok(());
            }
            let result = hits(engine, statuses, "document", &self.marker)?;
            let hit = &result[0];
            if ok
                && self.scoped(j)
                && result.as_array().is_some_and(|h| h.len() == 1)
                && hit["match_type"] == "content"
                && hit["root"] == "b"
                && hit["locator"]["path"] == path_spelling::cli_path(&self.file)
                && self.trace.frame.as_ref().is_some_and(|(id, rev)| {
                    hit["source_id"] == id.as_str() && hit["revision"] == rev.as_str()
                })
            {
                self.trace.applied += 1;
            }
            Ok(())
        }

        pub(super) fn poll(
            &mut self,
            engine: &mut Engine,
            statuses: &HashMap<String, RootStatus>,
            watches: &[RootWatch],
            epoch: u64,
            drained: bool,
        ) -> Result<bool> {
            let (a, b) = self.counts();
            if self.held.is_some() {
                self.trace.ledger_gap |= !present(engine);
            }
            let healthy = watches.len() == 2 && watches.iter().all(|(_, w, _)| w.alive());
            let timed_out = self.start.elapsed() > Duration::from_secs(180);
            let idle = drained
                && a.armed > 0
                && b.armed > 0
                && a.retained == 0
                && b.retained == 0
                && watches
                    .iter()
                    .all(|(_, w, _)| !w.lost.load(Ordering::Relaxed));
            if !idle {
                self.quiet = None;
            }
            if healthy
                && !timed_out
                && (!idle
                    || self.quiet.get_or_insert_with(Instant::now).elapsed()
                        < Duration::from_millis(600))
            {
                return Ok(false);
            }
            let clean = |c: Counts| {
                c.drops + c.disconnected + c.failed + c.empty + c.decode + c.unavailable == 0
            };
            let ready = healthy
                && !timed_out
                && idle
                && clean(a)
                && clean(b)
                && statuses.values().all(|s| {
                    s.watching && !s.queued && !s.stale && s.overflow == 0 && s.generation > 0
                })
                && epoch == 0;
            let tickets = self.collector.tickets.lock().unwrap().clone();
            eprintln!("loaded={} elapsed={:?} healthy={healthy} A={a:?} B={b:?} epoch={epoch} revokes={} trace={:?} tickets={tickets:?}",
                self.loaded, self.start.elapsed(), REVOKES.get(), self.trace);
            for (root, s) in statuses {
                eprintln!(
                    "{root} watching={} overflow={} generation={} queued={} stale={} gate={}",
                    s.watching, s.overflow, s.generation, s.queued, s.stale, s.gate
                );
            }
            if !ready {
                return Err("unavailable, contaminated or incomplete trial; inspect both roots".into());
            }
            if let Some(duration) = self.held {
                let t = &self.trace;
                if duration < Duration::from_secs(1)
                    || (a.full > 0) != self.loaded
                    || b.full != 0
                    || b.sent == 0
                    || !t.losses.is_empty()
                    || REVOKES.get() != 0
                    || !intact(engine, statuses)?
                    || t.changes == 0
                    || t.repairs != 0
                    || t.repairs_started != 0
                    || t.ledger_gap
                    || t.bad_scope
                    || (t.dispatched, t.started, t.chunks, t.completed, t.applied) != (1, 1, 2, 2, 1)
                    || tickets != [(true, true), (false, true)]
                    || hits(engine, statuses, "document", &self.marker)?[0]["revision"]
                        != t.frame.as_ref().unwrap().1
                {
                    return Err("B isolation or scoped publication not established".into());
                }
                return Ok(true);
            }

            let old = hits(engine, statuses, "document", "originalbody")?;
            self.previous = old[0]["revision"]
                .as_str()
                .ok_or("initial B document absent")?
                .into();
            if old[0]["locator"]["path"] != path_spelling::cli_path(&self.file)
                || hits(engine, statuses, "document", &self.marker)? != json!([])
                || a.sent + b.sent + a.full + b.full != 0
            {
                return Err("unexpected baseline".into());
            }
            let root = self.file.parent().unwrap();
            engine.upsert(Record {
                source_id: "ledger:witness".into(),
                kind: "ledger".into(),
                root: "b".into(),
                locator: Locator::Ledger {
                    ledger: path_spelling::cli_path(&root.join("accounts/ledger.json")),
                    seq: 1,
                    entry_id: "standing".into(),
                },
                revision: "fixed".into(),
                view: "index".into(),
                text: "standingprojection".into(),
                source: "fixture".into(),
                instance: path_spelling::cli_path(&root.join("accounts/instance.json")),
                supersedes: vec![],
            })?;
            engine.publish()?;
            if !intact(engine, statuses)? {
                return Err("B projection missing before hold".into());
            }
            // Initial full collection invokes revoke before the projection exists.
            REVOKES.set(0);
            self.quiet = None;
            self.hold()?;
            Ok(false)
        }
    }

    fn run(loaded: bool, dir: &Path) -> Result<()> {
        let control = |name: &str| -> Result<PathBuf> {
            Ok(std::env::var_os(name)
                .ok_or_else(|| format!("configure {name}"))?
                .into())
        };
        let a = dir.join("a");
        let b = dir.join("b");
        fs::create_dir(&a)?;
        fs::create_dir(&b)?;
        let churn = a.join("active.md");
        let file = b.join("stable.md");
        fs::write(&churn, "before")?;
        fs::write(&file, "originalbody")?;
        let c = policy::validate_config(Config {
            roots: vec![
                Root {
                    id: "a".into(),
                    path: a,
                },
                Root {
                    id: "b".into(),
                    path: b,
                },
            ],
            python: control("WORK_SEARCH_TEST_PYTHON")?,
            runtime: control("WORK_SEARCH_TEST_RUNTIME")?,
            lineup: control("WORK_SEARCH_TEST_LINEUP")?,
            metrics: control("WORK_SEARCH_TEST_METRICS")?,
            _legacy_timeout: None,
            exclude_paths: vec![],
            retained_text_bytes: MIB,
            process_memory_bytes: 512 * MIB,
        })?;
        let exe = control("WORK_SEARCH_TEST_CLI")?;
        if !exe.is_absolute() || !exe.is_file() {
            return Err("build and supply the matching work-search CLI".into());
        }
        REVOKES.set(0);
        let a = Log::default();
        let b = Log::default();
        watch::probe::ROOTS.set(vec![("a".into(), a.clone()), ("b".into(), b.clone())]);
        TRIAL.set(Some(Trial {
            collector: Collector {
                exe,
                tickets: Default::default(),
            },
            loaded,
            churn,
            file,
            a,
            b,
            marker: format!("bodymarker{}x{}", std::process::id(), now_ms()),
            start: Instant::now(),
            held: None,
            quiet: None,
            previous: String::new(),
            trace: Trace::default(),
        }));
        let result = serve(c, dir.join("config"), dir.join("state"));
        watch::probe::ROOTS.set(Vec::new());
        result
    }

    // Requires the matching CLI and real metrics and Lineup executables.
    // Run explicitly outside a disk ticket so the worker can acquire its own.
    // Supply METRICS_CONFIG when the runtime is outside the metrics checkout.
    #[test]
    #[ignore = "requires admitted live collector tickets and a matching CLI build"]
    fn cross_root_scoped_publication_under_pressure() {
        let outcomes = [false, true].map(|loaded| {
            let dir = test_dir("paired-watch");
            let result = run(loaded, &dir);
            fs::remove_dir_all(dir).unwrap();
            result
        });
        assert!(
            outcomes.iter().all(Result::is_ok),
            "idle, loaded: {outcomes:?}"
        );
    }
}

#[cfg(test)]
mod scoped_retry_tests {
    use super::*;

    fn job(paths: Vec<PathBuf>) -> Job {
        Job {
            root: "r".into(),
            full: false,
            reconcile: false,
            paths,
            byte_cap: SCOPED_CAP,
            epoch: 1,
        }
    }

    fn gap(path: &Path, reason: &str) -> Event {
        Event::Gap {
            path: path_spelling::cli_path(path),
            reason: reason.into(),
        }
    }

    fn failed_chunk(pass: &mut ScopedPass, inputs: &[PathBuf], events: Vec<Event>) {
        pass.begin_chunk(inputs.to_vec());
        for event in events {
            pass.observe(&event);
        }
        pass.observe(&Event::Done {
            root: "r".into(),
            bytes_read: 0,
            complete: false,
        });
        pass.end_chunk(None);
    }

    fn finish(
        pass: ScopedPass,
        j: &Job,
        s: &mut RootStatus,
        q: &mut Pending,
        ok: bool,
        now: Instant,
    ) {
        pass.finish(j, s, q, &HashSet::new(), ok, false, false, now);
    }

    const RACE: &str = "rewrite: revision changed; retry required";
    const CAP: &str = "document byte cap exceeded";

    #[test]
    fn mixed_chunks_only_retry_the_rewrite_and_preserve_the_parked_sibling() {
        let big = PathBuf::from("docs/big.md");
        let race = PathBuf::from("docs/race.md");
        let ok = PathBuf::from("docs/ok.md");
        let inputs = vec![big.clone(), race.clone(), ok.clone()];
        assert_eq!(
            body_chunks(vec![
                (big.clone(), 9 * MIB),
                (race.clone(), 10),
                (ok.clone(), 10)
            ])
            .len(),
            1
        );
        for reason in [
            CAP,
            "missing/unresolvable",
            "ledger not read: no Decide",
            "explicit exclusion",
        ] {
            for reverse in [false, true] {
                for split in [false, true] {
                    let now = Instant::now();
                    let mut s = RootStatus {
                        watching: true,
                        ..Default::default()
                    };
                    let mut q = Pending::default();
                    let mut pass = ScopedPass::default();
                    let mut gaps = [(big.clone(), reason), (race.clone(), RACE)];
                    if reverse {
                        gaps.reverse();
                    }
                    if split {
                        for (path, why) in gaps {
                            failed_chunk(
                                &mut pass,
                                std::slice::from_ref(&path),
                                vec![gap(&path, why)],
                            );
                        }
                        pass.begin_chunk(vec![ok.clone()]);
                        pass.end_chunk(None);
                    } else {
                        failed_chunk(
                            &mut pass,
                            &inputs,
                            gaps.iter().map(|(p, r)| gap(p, r)).collect(),
                        );
                    }
                    pass.observe(&gap(
                        Path::new("r"),
                        "one or more chunks incomplete; unseen records retained",
                    ));
                    finish(pass, &job(inputs.clone()), &mut s, &mut q, false, now);
                    assert_eq!(s.parked, ["docs/big.md"]);
                    assert!(s.queued && s.stale && !s.coverage_debt);
                    assert_eq!(s.generation, 0);
                    let mut retry = ScopedPass::default();
                    assert!(!q.ready(now + Duration::from_millis(249)));
                    let paths = q.take_ready(now + Duration::from_millis(250), &mut retry);
                    assert_eq!(paths, [race.clone()]);
                    assert_eq!(s.parked_total, 1);
                    assert!(q.paths.is_empty());
                    finish(retry, &job(paths), &mut s, &mut q, true, now);
                    assert_eq!(s.generation, 1);
                    assert!(s.stale && !s.queued && !s.coverage_debt);
                    assert_eq!(s.parked, ["docs/big.md"]);
                    q.changed(big.clone());
                    let mut recovery = ScopedPass::default();
                    let paths = q.take_ready(now, &mut recovery);
                    finish(recovery, &job(paths), &mut s, &mut q, true, now);
                    assert!(!s.has_parked() && !s.stale);
                }
            }
        }
    }

    #[test]
    fn fresh_work_does_not_advance_or_renew_a_retry() {
        let path = PathBuf::from("docs/a.md");
        let other = PathBuf::from("docs/b.md");
        let mut s = RootStatus {
            watching: true,
            ..Default::default()
        };
        let mut q = Pending::default();
        let mut now = Instant::now();
        q.changed(path.clone());
        for attempt in 0..=3 {
            let mut pass = ScopedPass::default();
            let paths = q.take_ready(now, &mut pass);
            assert_eq!(paths, [path.clone()]);
            failed_chunk(&mut pass, &paths, vec![gap(&path, RACE)]);
            if attempt == 1 {
                q.changed(other.clone());
            }
            q.follow_up(path.clone(), &mut s);
            finish(pass, &job(paths), &mut s, &mut q, false, now);
            if attempt == 3 {
                break;
            }
            if attempt == 0 {
                q.changed(other.clone());
            }
            if attempt < 2 {
                let mut sibling = ScopedPass::default();
                let paths = q.take_ready(now, &mut sibling);
                assert_eq!(paths, [other.clone()]);
                finish(sibling, &job(paths), &mut s, &mut q, true, now);
                assert!(s.queued && s.stale);
            }
            now += Duration::from_millis(250 << attempt);
            assert!(!q.ready(now - Duration::from_nanos(1)));
            assert!(q.ready(now));
        }
        assert_eq!(s.generation, 2);
        assert_eq!(s.parked, ["docs/a.md"]);
        assert!(!q.ready(now + Duration::from_secs(60)));
        q.changed(path.clone());
        let mut pass = ScopedPass::default();
        let paths = q.take_ready(now, &mut pass);
        assert_eq!(paths, [path.clone()]);
        assert!(pass.attempts.is_empty());
        assert_eq!(s.parked, ["docs/a.md"]);
        failed_chunk(&mut pass, &paths, vec![gap(&path, CAP)]);
        q.changed(path.clone());
        finish(pass, &job(paths), &mut s, &mut q, false, now);
        assert!(q.ready(now), "the in-flight change must remain eligible");
        assert!(s.queued);
        assert!(s.stale);
        assert_eq!(s.parked, ["docs/a.md"]);
        assert_eq!(s.parked_total, 1);
        assert_eq!(s.generation, 2);

        let mut recovery = ScopedPass::default();
        let paths = q.take_ready(now, &mut recovery);
        assert_eq!(paths, [path]);
        assert!(recovery.attempts.is_empty());
        assert!(s.has_parked(), "dispatch alone cannot establish recovery");
        finish(recovery, &job(paths), &mut s, &mut q, true, now);
        assert!(!s.has_parked());
        assert_eq!(s.generation, 3);
        assert!(!s.stale);
        assert!(!s.queued);
        assert!(q.paths.is_empty());
    }

    #[test]
    fn newer_change_preserves_first_failure_without_inheriting_a_timer() {
        let now = Instant::now();
        let path = PathBuf::from("docs/new.md");
        for reason in [CAP, RACE] {
            let mut s = RootStatus {
                watching: true,
                ..Default::default()
            };
            let mut q = Pending::default();
            q.changed(path.clone());
            let mut pass = ScopedPass::default();
            let paths = q.take_ready(now, &mut pass);
            failed_chunk(&mut pass, &paths, vec![gap(&path, reason)]);
            q.changed(path.clone());
            finish(pass, &job(paths), &mut s, &mut q, false, now);

            assert!(q.ready(now), "new input delayed after {reason}");
            if reason == CAP {
                assert_eq!(s.parked, ["docs/new.md"]);
            } else {
                assert!(!s.has_parked());
            }
            let mut fresh = ScopedPass::default();
            let paths = q.take_ready(now, &mut fresh);
            assert_eq!(paths, [path.clone()]);
            assert!(fresh.attempts.is_empty());
            finish(fresh, &job(paths), &mut s, &mut q, true, now);
            assert_eq!(s.generation, 1);
            assert!(!s.has_parked());
            assert!(!s.stale);
            assert!(q.paths.is_empty());
        }
    }

    #[test]
    fn eligible_neighbor_advances_before_retry_and_priority_is_unchanged() {
        let roots = ["a", "b"].map(|id| Root {
            id: id.into(),
            path: PathBuf::from(id),
        });
        let mut queues = HashMap::from([
            ("a".to_string(), Pending::default()),
            ("b".to_string(), Pending::default()),
        ]);
        let mut next = 0;
        let now = Instant::now();
        let mut a = RootStatus::default();
        let mut b = RootStatus {
            watching: true,
            ..Default::default()
        };
        let path = PathBuf::from("a/f.md");
        let mut pass = ScopedPass::default();
        failed_chunk(
            &mut pass,
            std::slice::from_ref(&path),
            vec![gap(&path, RACE)],
        );
        let mut first = job(vec![path]);
        first.root = "a".into();
        finish(
            pass,
            &first,
            &mut a,
            queues.get_mut("a").unwrap(),
            false,
            now,
        );
        queues
            .get_mut("b")
            .unwrap()
            .changed(PathBuf::from("b/f.md"));
        let empty = HashSet::new();
        let repairs = HashSet::from(["a".to_string()]);
        let initial = HashSet::from(["b".to_string()]);
        for (start, repair, expected) in [
            (&initial, &repairs, "b"),
            (&empty, &repairs, "a"),
            (&empty, &empty, "b"),
        ] {
            assert_eq!(
                select_next_root(&roots, &mut next, start, repair, &queues, now).as_deref(),
                Some(expected)
            );
        }
        let queue = queues.get_mut("b").unwrap();
        let mut sibling = ScopedPass::default();
        let mut second = job(queue.take_ready(now, &mut sibling));
        second.root = "b".into();
        assert_eq!(second.paths, [PathBuf::from("b/f.md")]);
        finish(sibling, &second, &mut b, queue, true, now);
        assert_eq!((a.generation, b.generation), (0, 1));
        assert!(a.queued && a.stale && !b.stale);
        assert_eq!(
            select_next_root(&roots, &mut next, &empty, &empty, &queues, now),
            None
        );
    }

    #[test]
    fn ticket_failures_only_cover_unfinished_inputs_in_that_chunk() {
        let path = PathBuf::from("a.md");
        let big = PathBuf::from("big.md");
        let alias = PathBuf::from("alias.md");
        let now = Instant::now();
        for (typed, code, delay) in [
            (Some(FailureClass::Deferred), 1, 15000),
            (Some(FailureClass::Permanent), 1, 0),
            (None, 75, 500),
            (None, 130, 500),
            (None, 2, 0),
        ] {
            let mut q = Pending::default();
            let mut s = RootStatus::default();
            let mut pass = ScopedPass::default();
            pass.attempts.insert("a.md".into(), 1);
            let j = job(vec![big.clone(), alias.clone(), path.clone()]);
            pass.begin_chunk(j.paths.clone());
            pass.observe(&gap(&big, CAP));
            pass.observe(&gap(&alias, "hardlink alias of a.md; content deduplicated"));
            if let Some(class) = typed {
                pass.observe(&Event::Failed {
                    root: "r".into(),
                    class,
                    code: "ticket".into(),
                });
            }
            pass.end_chunk(Some(gap_class(&classify_chunk_exit(Some(code), "exit"))));
            finish(pass, &j, &mut s, &mut q, false, now);
            assert!(s.parked.contains(&"big.md".to_owned()));
            assert!(!s.parked.contains(&"alias.md".to_owned()));
            if delay == 0 {
                assert_eq!(s.parked_total, 2);
                assert!(q.paths.is_empty());
            } else {
                let deadline = now + Duration::from_millis(delay);
                assert!(!q.ready(deadline - Duration::from_nanos(1)));
                let mut retry = ScopedPass::default();
                assert_eq!(q.take_ready(deadline, &mut retry), [path.clone()]);
                assert_eq!(retry.attempts["a.md"], if typed.is_some() { 1 } else { 2 });
            }
        }
    }

    #[test]
    fn child_scopes_survive_display_truncation_and_unknown_targets_cannot_expand_them() {
        let parent = PathBuf::from("docs");
        let long = parent.join(format!("{}.md", "q".repeat(1100)));
        let race = parent.join("race.md");
        let now = Instant::now();
        let mut s = RootStatus::default();
        let mut q = Pending::default();
        let mut pass = ScopedPass::default();
        for n in 0..257 {
            let path = parent.join(format!("{n}.md"));
            bounded_push(&mut s.gaps, format!("{n}: {CAP}"));
            failed_chunk(
                &mut pass,
                std::slice::from_ref(&path),
                vec![gap(&path, CAP)],
            );
        }
        failed_chunk(
            &mut pass,
            &[long.clone(), race.clone()],
            vec![
                gap(&long, CAP),
                gap(&race, "batch byte budget deferred; retry required"),
                gap(Path::new("../foreign.md"), RACE),
            ],
        );
        finish(pass, &job(vec![parent]), &mut s, &mut q, false, now);
        assert_eq!(s.parked.len(), 256);
        assert_eq!(s.parked_total, 258);
        assert!(s
            .parked_paths
            .contains_key(&path_spelling::normalized(&long)));
        assert!(s.coverage_debt);
        assert_eq!(
            q.take_ready(now + Duration::from_millis(250), &mut ScopedPass::default()),
            [race]
        );
        assert!(q.paths.is_empty());
    }

    #[test]
    fn deletion_stop_overflow_and_repairs_do_not_spawn_unbounded_work() {
        let mut s = RootStatus::default();
        let mut q = Pending::default();
        let now = Instant::now();
        let path = PathBuf::from("gone.md");
        let mut j = job(vec![path.clone()]);
        for stopped in [false, true] {
            let mut pass = ScopedPass::default();
            failed_chunk(&mut pass, &j.paths, vec![gap(&path, RACE)]);
            let mut deleted = HashSet::new();
            if !stopped {
                settle_deleted_parked(&mut s, &["gone.md".into()], &mut deleted);
            }
            pass.finish(&j, &mut s, &mut q, &deleted, false, false, stopped, now);
            assert!(!s.has_parked() && !s.queued);
        }
        let mut pass = ScopedPass::default();
        pass.bytes = MAX_PARKED_BYTES;
        pass.fail(path, FailureClass::Transient);
        finish(pass, &j, &mut s, &mut q, false, now);
        assert!(s.coverage_debt && !s.queued);
        j.reconcile = true;
        for full in [false, true] {
            j.full = full;
            finish(ScopedPass::default(), &j, &mut s, &mut q, false, now);
            assert!(s.coverage_debt && s.stale && !s.queued);
        }
        settle_reconcile_coverage(&mut s, false);
        finish(ScopedPass::default(), &j, &mut s, &mut q, true, now);
        assert!(!s.coverage_debt);
        assert_eq!(s.generation, 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn health_distinguishes_stale_watching_from_unavailable() {
        let path = test_dir("health");
        let roots = vec![Root {
            id: "r".into(),
            path: path.clone(),
        }];
        let mut statuses = HashMap::from([(
            "r".into(),
            RootStatus {
                watching: true,
                stale: true,
                ..Default::default()
            },
        )]);
        assert_eq!(health(&roots, &statuses)["healthy"], true);
        assert_eq!(health(&roots, &statuses)["stale_roots"], json!(["r"]));
        statuses.get_mut("r").unwrap().watching = false;
        assert_eq!(health(&roots, &statuses)["healthy"], false);
        statuses.get_mut("r").unwrap().watching = true;
        let missing = vec![Root {
            id: "r".into(),
            path: path.join("missing"),
        }];
        assert_eq!(
            health(&missing, &statuses)["unavailable_roots"],
            json!(["r"])
        );
    }
    #[cfg(windows)]
    #[test]
    fn discovery_refuses_live_pid_and_reclaims_gone_pid() {
        let path = test_dir("discovery").join("state.json");
        // Takeover accepts only records the writer could produce, so fixtures use real
        // capabilities.
        let current = State {
            address: "127.0.0.1:1".into(),
            capability: windows::capability().unwrap(),
            pid: std::process::id(),
            protocol: 1,
        };
        write_state(&path, &current).unwrap();
        let original = fs::read(&path).unwrap();
        assert!(write_state(&path, &current)
            .unwrap_err()
            .to_string()
            .contains("state PID is alive"));
        assert_eq!(fs::read(&path).unwrap(), original);
        let mut child = child_io::system_command("cmd.exe")
            .unwrap()
            .args(["/D", "/C", "exit", "0"])
            .spawn()
            .unwrap();
        let gone = child.id();
        child.wait().unwrap();
        assert!(!windows::process_alive(gone).unwrap());
        let old = State {
            pid: gone,
            ..current
        };
        fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();
        let next_capability = windows::capability().unwrap();
        let next = State {
            address: "127.0.0.1:2".into(),
            capability: next_capability.clone(),
            pid: std::process::id(),
            protocol: 1,
        };
        write_state(&path, &next).unwrap();
        let read: State = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(read.capability, next_capability);
        assert_eq!(read.pid, std::process::id());
        assert!(windows::process_alive(0).is_err());
        // Deliberately absent high PID also exercises OpenProcess error 87.
        assert!(!windows::process_alive(0xffff_fffc).unwrap());
    }
    #[cfg(windows)]
    #[test]
    fn concurrent_starters_cannot_both_publish_discovery() {
        let path = test_dir("discovery-race").join("state.json");
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let starters: Vec<_> = (0..2)
            .map(|i| {
                let path = path.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let state = State {
                        address: "127.0.0.1:1".into(),
                        capability: i.to_string(),
                        pid: std::process::id(),
                        protocol: 1,
                    };
                    barrier.wait();
                    write_state(&path, &state).is_ok()
                })
            })
            .collect();
        assert_eq!(
            starters
                .into_iter()
                .map(|s| s.join().unwrap())
                .filter(|ok| *ok)
                .count(),
            1
        );
    }
    #[test]
    fn root_revocation_removes_ledger_with_external_directory_locator_before_collect() {
        let mut e = Engine::new(MIB).unwrap();
        let ledger = Record {
            source_id: "l".into(),
            kind: "ledger".into(),
            root: "r".into(),
            locator: Locator::Ledger {
                ledger: concat!("D", ":/root/accounts/ledger.json").into(),
                seq: 1,
                entry_id: "E-test".into(),
            },
            revision: "1".into(),
            view: "index".into(),
            text: "previous projection".into(),
            source: "s".into(),
            instance: concat!("D", ":/root/another-directory/instance.json").into(),
            supersedes: vec![],
        };
        e.upsert(ledger).unwrap();
        e.publish().unwrap();
        assert!(revoke_ledgers(&mut e, "r"));
        assert!(e.records.is_empty());
        let stale = Record {
            source_id: "old-buffered".into(),
            kind: "ledger".into(),
            root: "r".into(),
            locator: Locator::Ledger {
                ledger: concat!("D", ":/root/accounts/ledger.json").into(),
                seq: 1,
                entry_id: "E-old".into(),
            },
            revision: "1".into(),
            view: "index".into(),
            text: "previous projection".into(),
            source: String::new(),
            instance: concat!("D", ":/root/another-directory/instance.json").into(),
            supersedes: vec![],
        };
        assert!(!upsert_visible(&mut e, stale, 0, 1).unwrap());
        assert!(e.records.is_empty());
        assert_eq!(
            e.query(
                "previous projection",
                None,
                None,
                "index",
                10,
                &HashMap::new()
            )
            .unwrap()["total"],
            0
        );
        assert!(!revoke_ledgers(&mut e, "r"));
    }
    #[test]
    fn unfinished_reconcile_retains_unseen_until_all_chunks_complete() {
        let mut engine = Engine::new(MIB).unwrap();
        for id in ["first-chunk", "later-chunk", "deleted-before-inventory"] {
            engine
                .upsert(Record {
                    source_id: id.into(),
                    kind: "document".into(),
                    root: "r".into(),
                    locator: Locator::Document {
                        path: format!(concat!("D", ":/docs/{id}.md"), id = id),
                        line: 1,
                        aliases: vec![],
                    },
                    revision: "old".into(),
                    view: "index".into(),
                    text: "body".into(),
                    source: String::new(),
                    instance: String::new(),
                    supersedes: vec![],
                })
                .unwrap();
        }
        let mut seen = HashSet::from(["first-chunk".into()]);
        assert!(unseen_sources(&engine, "r", &seen, false).is_empty());
        seen.insert("later-chunk".into());
        let remove = unseen_sources(&engine, "r", &seen, true);
        assert_eq!(remove, vec!["deleted-before-inventory"]);
        assert!(unseen_sources(&engine, "other", &seen, true).is_empty());
    }
    #[test]
    fn large_scoped_inventory_partitions_into_bounded_body_chunks() {
        let files: Vec<_> = (0..80)
            .map(|i| (PathBuf::from(format!(concat!("D", ":/docs/{i}.md"), i = i)), MAX_FILE))
            .collect();
        let chunks = body_chunks(files);
        assert_eq!(chunks.len(), 20);
        assert_eq!(chunks.iter().map(Vec::len).sum::<usize>(), 80);
        assert!(chunks.iter().all(|c| c.len() as u64 * MAX_FILE <= 32 * MIB));
        let ledgers = body_chunks(
            (0..40)
                .map(|i| {
                    (
                        PathBuf::from(format!(concat!("D", ":/docs/{i}/instance.json"), i = i)),
                        2 * MAX_FILE,
                    )
                })
                .collect(),
        );
        assert_eq!(ledgers.len(), 20);
    }
    #[cfg(windows)]
    #[test]
    fn loopback_daemon_auth_neutral_query_and_graceful_stop() {
        let root = test_dir("daemon");
        let state_path = root.join("state.json");
        let document = root.join("original.md");
        fs::write(&document, "owned fixture").unwrap();
        let c = Config {
            roots: vec![Root {
                id: "r".into(),
                path: root.clone(),
            }],
            python: root.join("unused-python.exe"),
            runtime: root.clone(),
            lineup: root.join("unused-lineup.cmd"),
            _legacy_timeout: None,
            metrics: root.join("unavailable-metrics.exe"),
            exclude_paths: vec![],
            retained_text_bytes: MIB,
            process_memory_bytes: 512 * MIB,
        };
        let config_path = root.join("config.json");
        fs::write(&config_path, serde_json::to_vec(&c).unwrap()).unwrap();
        let server_state = state_path.clone();
        let server = std::thread::spawn(move || serve(c, config_path, server_state));
        loop {
            if client(&state_path, "status", Value::Null).is_ok() {
                break;
            }
            if server.is_finished() {
                panic!("daemon startup failed: {:?}", server.join().unwrap());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        // Collect checks unavailable metrics and cannot walk any source. Public query has only neutral RAM content.
        let check = (|| -> Result<()> {
            let state: State = serde_json::from_slice(&fs::read(&state_path)?)?;
            // An incomplete/disconnected caller does not end the serving loop.
            let mut abandoned = TcpStream::connect(&state.address)?;
            abandoned.write_all(b"{")?;
            drop(abandoned);
            std::thread::sleep(Duration::from_millis(100));
            client(&state_path, "status", Value::Null)?;
            let mut rogue = TcpStream::connect(&state.address)?;
            rogue.set_read_timeout(Some(Duration::from_secs(2)))?;
            serde_json::to_writer(
                &mut rogue,
                &Request {
                    capability: "wrong".into(),
                    command: "status".into(),
                    args: Value::Null,
                },
            )?;
            rogue.write_all(b"\n")?;
            let denied = wire::read_json_line(&mut BufReader::new(rogue), MAX_WIRE)?
                .ok_or("missing denied response")?;
            let denied: Value = serde_json::from_slice(&denied)?;
            assert_eq!(denied["error"], "unauthorized");
            let record = Record {
                source_id: "neutral-doc".into(),
                kind: "document".into(),
                root: "r".into(),
                locator: Locator::Document {
                    path: document.to_string_lossy().into(),
                    line: 1,
                    aliases: vec![],
                },
                revision: "neutral-r1".into(),
                view: "index".into(),
                text: "RAM phrase".into(),
                source: String::new(),
                instance: String::new(),
                supersedes: vec![],
            };
            client(
                &state_path,
                "ingest",
                serde_json::to_value(Event::Upsert { record })?,
            )?;
            let forged = Record {
                source_id: "forged-ledger".into(),
                kind: "ledger".into(),
                root: "r".into(),
                locator: Locator::Ledger {
                    ledger: document.to_string_lossy().into(),
                    seq: 1,
                    entry_id: "E-forged".into(),
                },
                revision: "1".into(),
                view: "index".into(),
                text: "not a runtime view".into(),
                source: String::new(),
                instance: String::new(),
                supersedes: vec![],
            };
            assert!(client(
                &state_path,
                "ingest",
                serde_json::to_value(Event::Upsert { record: forged })?
            )
            .is_err());
            let collector_owned = Record {
                source_id: format!(
                    "document:{}",
                    path_spelling::normalized(&fs::canonicalize(&document)?)
                ),
                kind: "document".into(),
                root: "r".into(),
                locator: Locator::Document {
                    path: document.to_string_lossy().into(),
                    line: 1,
                    aliases: vec![],
                },
                revision: "neutral-r2".into(),
                view: "index".into(),
                text: "neutral replacement".into(),
                source: String::new(),
                instance: String::new(),
                supersedes: vec![],
            };
            assert!(client(
                &state_path,
                "ingest",
                serde_json::to_value(Event::Upsert {
                    record: collector_owned
                })?
            )
            .is_err());
            fs::write(&document, "source changed without ingest")?;
            let q = client(
                &state_path,
                "query",
                json!({"text":"RAM phrase","kind":"document","root":"r","limit":10}),
            )?;
            assert_eq!(q["total"], 1);
            assert_eq!(q["hits"][0]["revision"], "neutral-r1");
            let s = client(&state_path, "status", Value::Null)?;
            assert_eq!(s["roots"]["r"]["stale"], true);
            assert_eq!(s["roots"]["r"]["queued"], true);
            client(
                &state_path,
                "ingest",
                serde_json::to_value(Event::Delete {
                    source_id: "neutral-doc".into(),
                    view: "index".into(),
                })?,
            )?;
            assert_eq!(
                client(&state_path, "query", json!({"text":"RAM phrase"}))?["total"],
                0
            );
            Ok(())
        })();
        let stopped = client(&state_path, "stop", Value::Null);
        let ended = server.join().unwrap();
        assert!(stopped.is_ok());
        assert!(ended.is_ok());
        check.unwrap();
        assert!(TcpStream::connect(
            serde_json::from_slice::<State>(&fs::read(&state_path).unwrap())
                .unwrap()
                .address
        )
        .is_err());
    }
    #[test]
    fn overflow_and_capability() {
        let mut s = RootStatus::default();
        mark_change(&mut s, true);
        assert!(s.stale && s.queued);
        assert_eq!(s.overflow, 1);
        assert!(authorized("abc", "abc"));
        assert!(!authorized("ab", "abc"));
        assert!(!authorized("abd", "abc"));
    }
    #[test]
    fn known_instances_prunes_and_tracks_running_totals() {
        let mut ki = KnownInstances::default();
        let a = PathBuf::from(concat!("X", ":/root/sub/a/instance.json"));
        let b = PathBuf::from(concat!("X", ":/root/sub/b/instance.json"));
        let c = PathBuf::from(concat!("X", ":/root/other/c/instance.json"));
        assert_eq!(ki.insert("r", a.clone()), Ok(true));
        assert_eq!(ki.insert("r", a.clone()), Ok(false));
        assert_eq!(ki.insert("r", b.clone()), Ok(true));
        assert_eq!(ki.insert("r", c.clone()), Ok(true));
        assert_eq!(ki.total_count, 3);
        let expected_bytes = KnownInstances::entry_bytes(&a)
            + KnownInstances::entry_bytes(&b)
            + KnownInstances::entry_bytes(&c);
        assert_eq!(ki.total_bytes, expected_bytes);

        ki.prune_within("r", Path::new(concat!("X", ":/root/sub/a")));
        assert_eq!(ki.total_count, 2);
        assert_eq!(
            ki.total_bytes,
            KnownInstances::entry_bytes(&b) + KnownInstances::entry_bytes(&c)
        );

        ki.prune_instance("r", &b);
        assert_eq!(ki.total_count, 1);
        assert_eq!(ki.total_bytes, KnownInstances::entry_bytes(&c));

        let seen = HashSet::new();
        ki.prune_unseen("r", &seen);
        assert_eq!(ki.total_count, 0);
        assert_eq!(ki.total_bytes, 0);
    }
    #[test]
    fn known_instance_replay_excludes_deleted_members_at_escalation_boundary() {
        let mut known = KnownInstances::default();
        let survivors: HashSet<_> = (0..4096)
            .map(|n| PathBuf::from(format!("root/live/{n}/instance.json")))
            .collect();
        for survivor in &survivors {
            assert_eq!(known.insert("root", survivor.clone()), Ok(true));
        }
        let dead_instance = PathBuf::from("root/removed/instance.json");
        let dead_child = PathBuf::from("root/removed-tree/nested/instance.json");
        let unrelated = PathBuf::from("unrelated/instance.json");
        assert_eq!(known.insert("root", dead_instance.clone()), Ok(true));
        assert_eq!(known.insert("root", dead_child.clone()), Ok(true));
        assert_eq!(known.insert("other", unrelated.clone()), Ok(true));
        assert!(known.get("root").unwrap().len() > 4096);

        known.prune_instance("root", &dead_instance);
        known.prune_within("root", Path::new("root/removed-tree"));
        let mut replay = HashSet::new();
        replay.extend(known.get("root").unwrap().iter().cloned());
        assert_eq!(replay, survivors);
        assert_eq!(replay.len(), 4096);
        assert_eq!(known.get("other"), Some(&HashSet::from([unrelated])));
        let event = PathBuf::from("root/changed.md");
        assert!(replay.len() + 1 > 4096);
        assert!(replay.insert(event.clone()));
        assert!(replay.remove(&event));
        assert_eq!(replay, survivors);
        assert!(!replay.contains(&dead_instance));
        assert!(!replay.contains(&dead_child));
    }

    fn check_known_membership(known: &KnownInstances, root: &str, paths: &[&PathBuf]) {
        let expected = paths.iter().map(|path| (*path).clone()).collect();
        assert_eq!(known.get(root), Some(&expected));
        let entries = known.by_root.values().flatten();
        assert_eq!(known.total_count, entries.clone().count());
        assert_eq!(
            known.total_bytes,
            entries.map(|path| path.as_os_str().len() * 2 + 64).sum::<usize>()
        );
    }

    #[test]
    fn complete_root_pass_reclaims_replacement_capacity_at_both_bounds() {
        const BYTE_CAP: usize = 64 * MIB as usize;
        for (capacity, path_len) in [(MAX_RECORDS, 32), (BYTE_CAP / 1024, 480)] {
            for replacement_first in [true, false] {
                let instance = |n: usize| {
                    let name = format!("{n:06}");
                    let padding = "x".repeat(path_len - name.len());
                    PathBuf::from(format!("{name}{padding}"))
                };
                let mut known = KnownInstances::default();
                let [absent, survivor, replacement] = [instance(0), instance(1), instance(2)];
                assert_eq!(known.insert("repair", absent.clone()), Ok(true));
                assert_eq!(known.insert("repair", survivor.clone()), Ok(true));
                for n in 3..=capacity {
                    assert_eq!(known.insert("other", instance(n)), Ok(true));
                }
                let other = known.get("other").unwrap().clone();
                let full_totals = (known.total_count, known.total_bytes);
                assert_eq!(full_totals, (capacity, capacity * (path_len * 2 + 64)));

                let job = Job {
                    root: "repair".into(),
                    epoch: 7,
                    full: false,
                    reconcile: true,
                    paths: vec![],
                    byte_cap: MIB,
                };
                let mut status = RootStatus::default();
                let mut pass = KnownInstancePass::default();
                let mut engine = Engine::new(MIB).unwrap();
                let document = |root: &str, id: &str| Record {
                    source_id: id.into(),
                    kind: "document".into(),
                    root: root.into(),
                    locator: Locator::Document {
                        path: format!("{id}.md"),
                        line: 1,
                        aliases: vec![],
                    },
                    revision: "1".into(),
                    view: "index".into(),
                    text: "body".into(),
                    source: String::new(),
                    instance: String::new(),
                    supersedes: vec![],
                };
                engine.upsert(document(&job.root, "old-repair-record")).unwrap();
                engine.upsert(document("other", "other-record")).unwrap();
                let replacement_record = Record {
                    kind: "ledger".into(),
                    locator: Locator::Ledger {
                        ledger: "ledger.json".into(),
                        seq: 1,
                        entry_id: "replacement".into(),
                    },
                    instance: replacement.to_string_lossy().into_owned(),
                    ..document(&job.root, "replacement")
                };
                assert!(!upsert_visible(
                    &mut engine, replacement_record.clone(), job.epoch, job.epoch + 1
                ).unwrap());

                let observe = |known: &mut KnownInstances, pass: &mut KnownInstancePass, fits| {
                    if replacement_first {
                        assert_eq!(pass.observe(known, &job.root, &replacement), fits);
                    }
                    assert!(pass.observe(known, &job.root, &survivor));
                    assert!(pass.observe(known, &job.root, &survivor));
                    if !replacement_first {
                        assert_eq!(pass.observe(known, &job.root, &replacement), fits);
                    }
                };
                observe(&mut known, &mut pass, false);
                let mut scoped = job.clone();
                scoped.reconcile = false;
                assert!(!pass.finish(&mut known, &scoped, true, job.epoch, false, None));
                assert!(!pass.finish(&mut known, &job, false, job.epoch, false, None));
                assert!(!pass.finish(&mut known, &job, true, job.epoch + 1, false, None));
                assert!(!pass.finish(&mut known, &job, true, job.epoch, true, None));
                assert!(!pass.finish(
                    &mut known, &job, true, job.epoch, false, Some(FailureClass::Transient)
                ));
                check_known_membership(&known, &job.root, &[&absent, &survivor]);

                let job_ok = pass.finish(&mut known, &job, true, job.epoch, false, None);
                assert!(!job_ok);
                let seen = HashSet::from([replacement_record.source_id.clone()]);
                assert!(unseen_sources(&engine, &job.root, &seen, job_ok).is_empty());
                assert!(matches!(
                    end_disposition(job_ok, job.reconcile, None, 0),
                    EndDisposition::DoneWithCoverageDebt
                ));
                status.coverage_debt = true;
                check_known_membership(&known, &job.root, &[&survivor]);
                assert_eq!(known.get("other"), Some(&other));
                assert_eq!(
                    (known.total_count, known.total_bytes),
                    (full_totals.0 - 1, full_totals.1 - KnownInstances::entry_bytes(&absent))
                );
                let reused = instance(capacity + 1);
                assert_eq!(known.insert("other", reused.clone()), Ok(true));
                assert_eq!((known.total_count, known.total_bytes), full_totals);
                known.prune_instance("other", &reused);
                assert_eq!(known.get("other"), Some(&other));

                for _ in 0..2 {
                    let mut pass = KnownInstancePass::default();
                    observe(&mut known, &mut pass, true);
                    assert!(upsert_visible(
                        &mut engine, replacement_record.clone(), job.epoch, job.epoch
                    ).unwrap());
                    let job_ok = pass.finish(&mut known, &job, true, job.epoch, false, None);
                    assert!(job_ok);
                    for id in unseen_sources(&engine, &job.root, &seen, job_ok) {
                        engine.delete(&id, "index");
                    }
                    let visible: HashSet<_> =
                        engine.records.values().map(|record| record.source_id.as_str()).collect();
                    assert_eq!(visible, HashSet::from(["replacement", "other-record"]));
                    settle_reconcile_coverage(&mut status, false);
                    assert!(!status.coverage_debt);
                    check_known_membership(&known, &job.root, &[&replacement, &survivor]);
                    assert_eq!(known.get("other"), Some(&other));
                    assert_eq!((known.total_count, known.total_bytes), full_totals);
                }

                // Every old member is genuinely live. An additional path stays
                // refused at the same bound and no retry is scheduled here.
                let mut pass = KnownInstancePass::default();
                observe(&mut known, &mut pass, true);
                assert!(!pass.observe(&mut known, &job.root, &absent));
                let job_ok = pass.finish(&mut known, &job, true, job.epoch, false, None);
                assert!(matches!(
                    end_disposition(job_ok, job.reconcile, None, 0),
                    EndDisposition::DoneWithCoverageDebt
                ));
                check_known_membership(&known, &job.root, &[&replacement, &survivor]);
                assert_eq!(known.get("other"), Some(&other));
                assert_eq!((known.total_count, known.total_bytes), full_totals);
            }
        }
    }

    #[test]
    fn gap_classification_and_root_rotation_prevent_hot_retry_starvation() {
        assert!(is_transient_gap("ledger/instance rewritten during view; retry"));
        assert!(is_transient_gap("inventory directory changed during page"));
        assert!(is_transient_gap("document unavailable"));
        assert!(!is_transient_gap("junction/symlink outside root"));
        assert!(!is_transient_gap("ledger not read: runtime has no Decide"));
        assert!(!is_transient_gap("walk depth/count cap"));
        assert!(!is_transient_gap("batch count bound reached"));
        assert!(!is_transient_gap("document byte cap exceeded"));
        assert!(!is_transient_gap("encoded wire frame cap exceeded"));
        assert!(!is_transient_gap("non-unicode path name"));
        assert!(!is_transient_gap("missing/unresolvable"));
        assert!(is_transient_gap("batch byte budget deferred; retry required"));
        assert!(is_transient_gap("ledger view byte budget deferred; retry required"));

        let roots = vec![
            Root {
                id: "r1".into(),
                path: PathBuf::from(concat!("X", ":/r1")),
            },
            Root {
                id: "r2".into(),
                path: PathBuf::from(concat!("X", ":/r2")),
            },
        ];
        let mut next = 0usize;
        let initial = HashSet::new();
        let reconcile = HashSet::new();
        let mut pending = HashMap::new();
        for r in &roots {
            let mut queue = Pending::default();
            queue.changed(r.path.join("a.md"));
            pending.insert(r.id.clone(), queue);
        }
        let now = Instant::now();
        // Round-robin rotates between r1 and r2
        assert_eq!(
            select_next_root(&roots, &mut next, &initial, &reconcile, &pending, now),
            Some("r1".into())
        );
        assert_eq!(
            select_next_root(&roots, &mut next, &initial, &reconcile, &pending, now),
            Some("r2".into())
        );
        // Backoff on r1 skips r1 until its path is eligible.
        let q = pending.get_mut("r1").unwrap();
        q.paths.values_mut().next().unwrap().1 = Schedule::Retry {
            due: now + Duration::from_secs(10),
            attempts: 1,
        };
        assert_eq!(
            select_next_root(&roots, &mut next, &initial, &reconcile, &pending, now),
            Some("r2".into())
        );
    }
    #[test]
    fn root_status_distinguishes_zero_logical_work_from_pre_done_partial_logical_debit() {
        let idle = RootStatus::default();
        assert_eq!(idle.bytes_read, 0);
        assert!(!idle.logical_bytes_incomplete);

        let mut partial = RootStatus::default();
        partial.bytes_read = partial.bytes_read.saturating_add(512);
        partial.logical_bytes_incomplete = true;
        let roundtrip: RootStatus =
            serde_json::from_str(&serde_json::to_string(&partial).unwrap()).unwrap();
        assert_eq!(roundtrip.bytes_read, 512);
        assert!(roundtrip.logical_bytes_incomplete);
    }

    #[test]
    fn child_failure_class_and_scoped_park_disposition_invariants() {
        // 1. ClassifiedError mapping + permanent default.
        let deferred = child_io::ClassifiedError::deferred("gate busy");
        assert_eq!(child_io::failure_class(deferred.as_ref()), FailureClass::Deferred);
        let transient = child_io::ClassifiedError::transient("inventory directory changed during page");
        assert_eq!(child_io::failure_class(transient.as_ref()), FailureClass::Transient);
        let perm: Box<dyn std::error::Error + Send + Sync> = "read byte cap exceeded".into();
        assert_eq!(child_io::failure_class(perm.as_ref()), FailureClass::Permanent);

        // Negative control: untyped exit-code failure remains non-transient.
        assert!(!is_transient_gap("collector incomplete/failed: exit code: 1; root stays stale"));

        // Study 40 L1: lineup-origin exit codes 75/130 classify as transient; 2 and collector codes remain non-transient.
        let r75 = classify_chunk_exit(Some(75), "exit code: 75");
        assert!(is_transient_gap(&r75));
        assert!(matches!(
            end_disposition(false, false, Some(FailureClass::Transient), 0),
            EndDisposition::Requeue { counts_attempt: true, .. }
        ));
        assert_eq!(
            end_disposition(false, false, Some(FailureClass::Transient), MAX_TRANSIENT_RETRIES),
            EndDisposition::Park
        );
        let r130 = classify_chunk_exit(Some(130), "exit code: 130");
        assert!(is_transient_gap(&r130));
        let r2 = classify_chunk_exit(Some(2), "exit code: 2");
        assert!(!is_transient_gap(&r2));
        assert_eq!(end_disposition(false, false, None, 0), EndDisposition::Park);
        let r1 = classify_chunk_exit(Some(1), "exit code: 1");
        assert!(!is_transient_gap(&r1));
        assert!(!is_transient_gap(&classify_chunk_exit(None, "signal")));

        // Precedence: stop_error overrides launcher exit 75; launcher exit 75 overrides broken-pipe input_error.
        let stop_err = finalize_chunk_exit(
            Some("collector stop grace expired; native settlement unconfirmed".into()),
            Some("broken pipe".into()),
            false,
            Some(75),
            "exit code: 75",
            Ok((false, vec![], vec![], None)),
        )
        .unwrap_err();
        assert!(stop_err.to_string().contains("stop grace expired"));

        let early_75 = finalize_chunk_exit(
            None,
            Some("broken pipe while writing stdin frame".into()),
            false,
            Some(75),
            "exit code: 75",
            Ok((false, vec![], vec![], None)),
        )
        .unwrap_err();
        assert_eq!(early_75.to_string(), r75);
        assert!(is_transient_gap(&early_75.to_string()));

        let early_2 = finalize_chunk_exit(
            None,
            Some("broken pipe while writing stdin frame".into()),
            false,
            Some(2),
            "exit code: 2",
            Ok((false, vec![], vec![], None)),
        )
        .unwrap_err();
        assert_eq!(early_2.to_string(), r2);
        assert!(!is_transient_gap(&early_2.to_string()));

        // 2. read_chunk_stream forwards Event::Failed with class and enforces root match.
        let (tx, rx) = mpsc::sync_channel(8);
        let stop = AtomicBool::new(false);
        let failed_line = serde_json::to_string(&Event::Failed {
            root: "r1".into(),
            class: FailureClass::Deferred,
            code: "gate busy".into(),
        })
        .unwrap()
            + "\n";
        let mut cursor = std::io::Cursor::new(failed_line.as_bytes());
        let (complete, _, _, class) = read_chunk_stream(&mut cursor, "r1", 1, &tx, &stop).unwrap();
        assert!(!complete);
        assert_eq!(class, Some(FailureClass::Deferred));
        let mut saw_failed = false;
        while let Ok(msg) = rx.try_recv() {
            if let Worker::Event(r, _, Event::Failed { class, .. }) = msg {
                assert_eq!(r, "r1");
                assert_eq!(class, FailureClass::Deferred);
                saw_failed = true;
            }
        }
        assert!(saw_failed);

        let wrong_root_line = serde_json::to_string(&Event::Failed {
            root: "other".into(),
            class: FailureClass::Deferred,
            code: "gate busy".into(),
        })
        .unwrap()
            + "\n";
        let mut bad_cursor = std::io::Cursor::new(wrong_root_line.as_bytes());
        assert!(read_chunk_stream(&mut bad_cursor, "r1", 1, &tx, &stop).is_err());

        // 3. end_disposition table: deferred >= 15s without consuming attempt budget;
        //    transient 250/500/1000ms then Park at 3; permanent -> Park; incomplete reconcile -> coverage debt.
        for attempt in 0..=10 {
            assert_eq!(
                end_disposition(false, false, Some(FailureClass::Deferred), attempt),
                EndDisposition::Requeue {
                    delay: Duration::from_secs(15),
                    counts_attempt: false,
                }
            );
        }
        assert_eq!(
            end_disposition(false, false, Some(FailureClass::Transient), 0),
            EndDisposition::Requeue {
                delay: Duration::from_millis(250),
                counts_attempt: true,
            }
        );
        assert_eq!(
            end_disposition(false, false, Some(FailureClass::Transient), 1),
            EndDisposition::Requeue {
                delay: Duration::from_millis(500),
                counts_attempt: true,
            }
        );
        assert_eq!(
            end_disposition(false, false, Some(FailureClass::Transient), 2),
            EndDisposition::Requeue {
                delay: Duration::from_millis(1000),
                counts_attempt: true,
            }
        );
        assert_eq!(
            end_disposition(false, false, Some(FailureClass::Transient), 3),
            EndDisposition::Park
        );
        assert_eq!(
            end_disposition(false, false, Some(FailureClass::Permanent), 0),
            EndDisposition::Park
        );
        assert_eq!(
            end_disposition(false, true, Some(FailureClass::Deferred), 0),
            EndDisposition::DoneWithCoverageDebt
        );
        assert_eq!(
            end_disposition(true, false, Some(FailureClass::Permanent), 0),
            EndDisposition::Done
        );
    }

    #[test]
    fn rootstatus_defaults_compatibly_for_parked_and_coverage_debt() {
        let mut old_status: RootStatus = serde_json::from_value(json!({
            "watching": true,
            "stale": false,
            "queued": false,
            "overflow": 0,
            "generation": 1,
            "last_success_ms": 0,
            "last_change_ms": 0,
            "bytes_read": 0,
            "process_read_bytes": 0,
            "collector_cpu_seconds": 0.0,
            "collector_peak_commit_bytes": 0,
            "gate": "idle",
            "gaps": [],
            "metadata_only": []
        }))
        .unwrap();
        assert!(old_status.parked.is_empty());
        assert!(!old_status.coverage_debt);
        bounded_push(&mut old_status.parked, concat!("X", ":/docs/a.md").into());
        assert_eq!(old_status.parked, vec![concat!("X", ":/docs/a.md")]);
    }
}

#[cfg(test)]
mod medium_recovery_tests {
    use super::*;

    #[test]
    fn handle_query_request_validates_filters_strictly_and_echoes_effective_filters() {
        let mut engine = Engine::new(MIB).unwrap();
        engine
            .upsert(Record {
                source_id: "doc-1".into(),
                kind: "document".into(),
                root: "r1".into(),
                locator: Locator::Document {
                    path: concat!("X", ":/r1/doc.md").into(),
                    line: 1,
                    aliases: vec![],
                },
                revision: "1".into(),
                view: "index".into(),
                text: "alpha beta".into(),
                source: String::new(),
                instance: String::new(),
                supersedes: vec![],
            })
            .unwrap();
        engine.publish().unwrap();
        let statuses = HashMap::from([("r1".to_owned(), RootStatus::default())]);

        // Valid request with null/omitted optional filters succeeds and echoes effective filters.
        let ok = handle_query_request(
            &engine,
            &json!({"text": "alpha", "kind": null, "root": null, "view": "index", "limit": 10}),
            &statuses,
        )
        .unwrap();
        assert_eq!(ok["total"], 1);
        assert_eq!(
            ok["filters"],
            json!({"kind": null, "root": null, "view": "index", "limit": 10})
        );

        // Present-but-non-string kind/root/view, non-integer limit, and unknown root are all rejected.
        assert!(handle_query_request(&engine, &json!({"text": "alpha", "kind": 123}), &statuses).is_err());
        assert!(handle_query_request(&engine, &json!({"text": "alpha", "root": true}), &statuses).is_err());
        assert!(handle_query_request(&engine, &json!({"text": "alpha", "view": ["index"]}), &statuses).is_err());
        assert!(handle_query_request(&engine, &json!({"text": "alpha", "limit": "20"}), &statuses).is_err());
        assert!(handle_query_request(&engine, &json!({"text": "alpha", "limit": -5}), &statuses).is_err());
        assert!(handle_query_request(&engine, &json!({"text": "alpha", "root": "unknown-root"}), &statuses).is_err());
    }

    #[test]
    fn hardlink_alias_tracker_re_admits_surviving_alias_when_winner_deleted() {
        let dir = test_dir("hl-alias-tracker");
        let a = dir.join("a.md");
        let b = dir.join("b.md");
        fs::write(&a, "shared hardlink text").unwrap();
        fs::hard_link(&a, &b).unwrap();

        let mut tracker = HardlinkAliasTracker::default();
        tracker.record_from_gap(
            "r1",
            &path_spelling::cli_path(&b),
            &format!("hardlink alias of {}; content deduplicated", path_spelling::cli_path(&a)),
        );
        // Simulate deleting winner `a.md` while hardlink `b.md` survives.
        fs::remove_file(&a).unwrap();
        let surviving = tracker.take_surviving_for_deleted_path("r1", &a);
        assert_eq!(surviving.len(), 1);
        assert_eq!(
            path_spelling::normalized(&surviving[0]),
            path_spelling::normalized(&b),
            "surviving alias b.md must be queued when winner a.md is deleted"
        );
        assert!(surviving[0].exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn stdin_frame_budget_splits_cursor_and_body_batches_and_refuses_indivisible_items() {
        let mut dirs = std::collections::VecDeque::new();
        for i in 0..8 {
            dirs.push_back(InventoryCursor {
                path: PathBuf::from(format!(concat!("X", ":/root/dir-{i:02}-segment"), i = i)),
                offset: 0,
                revision: None,
            });
        }
        dirs.push_back(InventoryCursor {
            path: PathBuf::from(format!(concat!("X", ":/root/{}"), "x".repeat(400))),
            offset: 0,
            revision: None,
        });
        let mut visited = HashSet::new();
        let mut batches = 0usize;
        let mut total_cursors = 0usize;
        let mut total_refused = 0usize;
        while !dirs.is_empty() {
            let (batch, refused) = take_bounded_cursors(&mut dirs, &mut visited, 260);
            total_refused += refused.len();
            if !batch.is_empty() {
                assert!(json_frame_len(&batch) <= 260);
                batches += 1;
                total_cursors += batch.len();
            }
        }
        assert!(batches >= 2, "cursor batches must split under tight stdin cap");
        assert_eq!(total_cursors, 8);
        assert_eq!(total_refused, 1);

        let files: Vec<(PathBuf, u64)> = (0..6)
            .map(|i| (PathBuf::from(format!(concat!("X", ":/root/file-{i:02}-padding.md"), i = i)), 1024))
            .chain(std::iter::once((
                PathBuf::from(format!(concat!("X", ":/root/{}.md"), "y".repeat(300))),
                1024,
            )))
            .collect();
        let (chunks, refused_paths) = body_chunks_bounded(files, 160);
        assert!(chunks.len() >= 2, "body path chunks must split under tight stdin cap");
        for chunk in &chunks {
            assert!(json_frame_len(chunk) <= 160);
        }
        assert_eq!(refused_paths.len(), 1);
    }
}

#[cfg(test)]
mod coverage_identity_and_isolation_tests {
    use super::*;

    fn doc_record(source_id: &str, path: &Path, text: &str) -> Record {
        Record {
            source_id: source_id.into(),
            kind: "document".into(),
            root: "r".into(),
            locator: Locator::Document {
                path: path_spelling::cli_path(path),
                line: 1,
                aliases: vec![],
            },
            revision: "1".into(),
            view: "index".into(),
            text: text.into(),
            source: String::new(),
            instance: String::new(),
            supersedes: vec![],
        }
    }

    fn fixture_config(roots: Vec<Root>) -> Config {
        let control = roots[0].path.clone();
        Config {
            roots,
            python: control.clone(),
            runtime: control.clone(),
            lineup: control.clone(),
            _legacy_timeout: None,
            metrics: control,
            exclude_paths: vec![],
            retained_text_bytes: MIB,
            process_memory_bytes: 512 * MIB,
        }
    }

    #[cfg(windows)]
    fn short_spelling(p: &Path) -> Option<PathBuf> {
        use std::os::windows::ffi::OsStringExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetShortPathNameW(long: *const u16, short: *mut u16, len: u32) -> u32;
        }
        let wide = windows::wide(p);
        let mut buf = vec![0u16; 32768];
        let n = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) }
            as usize;
        if n == 0 || n >= buf.len() {
            return None;
        }
        let short = PathBuf::from(std::ffi::OsString::from_wide(&buf[..n]));
        let name = short.file_name()?.to_owned();
        (name.as_os_str() != p.file_name()?).then(|| p.with_file_name(name))
    }
    #[cfg(not(windows))]
    fn short_spelling(_: &Path) -> Option<PathBuf> {
        None
    }

    #[test]
    fn short_name_deletion_resolves_indexed_long_spelling_under_surviving_parent() {
        let root = test_dir("short-delete");
        let dir = root.join("notes");
        fs::create_dir(&dir).unwrap();
        let ghost = dir.join("long-name-notes.md");
        let kept = dir.join("long-name-kept.md");
        fs::write(&ghost, "ghost words").unwrap();
        fs::write(&kept, "kept words").unwrap();
        let ghost_c = path_spelling::cli_path(&fs::canonicalize(&ghost).unwrap());
        let kept_c = path_spelling::cli_path(&fs::canonicalize(&kept).unwrap());
        let mut engine = Engine::new(MIB).unwrap();
        for spelled in [&ghost_c, &kept_c] {
            let id = format!("document:{}", path_spelling::normalized(Path::new(spelled)));
            engine.upsert(doc_record(&id, Path::new(spelled), "body")).unwrap();
        }
        // Delete through the volume's real 8.3 name when it generates one, as the
        // notification would report it; otherwise use the same form synthetically.
        // A parked entry refreshed through its 8.3 spelling clears the long key.
        if let Some(short_kept) = short_spelling(&kept) {
            let mut s = RootStatus::default();
            s.park(&long_spelling(&short_kept));
            unpark_spellings(&mut s, &kept);
            assert!(!s.has_parked());
            s.park(&long_spelling(&kept));
            unpark_spellings(&mut s, &short_kept);
            assert!(!s.has_parked());
        }
        let short = match short_spelling(&ghost) {
            Some(short) => {
                fs::remove_file(&short).unwrap();
                short
            }
            None => {
                fs::remove_file(&ghost).unwrap();
                dir.join("LONG-N~1.MD")
            }
        };
        assert!(!ghost.exists());
        assert!(policy::short_name_spelling(&short));
        let resolved =
            deleted_spellings(&engine, "r", &root, &path_spelling::cli_path(&short), &[]);
        assert!(resolved.spellings.contains(&ghost_c), "{resolved:?}");
        assert!(!resolved.spellings.contains(&kept_c), "{resolved:?}");
        assert!(resolved.unverified.is_empty(), "{resolved:?}");
        // Another root's records and long spellings are untouched by the sweep.
        assert_eq!(
            deleted_spellings(&engine, "other", &root, &path_spelling::cli_path(&short), &[]),
            ResolvedDeletion {
                spellings: vec![path_spelling::cli_path(&short)],
                unverified: vec![],
            }
        );
        assert_eq!(
            deleted_spellings(&engine, "r", &root, &ghost_c, &[]).spellings,
            vec![ghost_c.clone()]
        );
        let _ = fs::remove_dir_all(&root);
    }

    // A metadata-only entry with a fixed path and a revision of the given length; the
    // spellings are fixed so the fixture location never moves a boundary.
    fn bound_entry(tag: usize, path_len: usize, revision_len: usize) -> MetadataOnly {
        let prefix = format!(concat!("X", ":/bound/{tag:04}-"), tag = tag);
        assert!(path_len >= prefix.len());
        MetadataOnly {
            path: format!("{prefix}{}", "p".repeat(path_len - prefix.len())),
            size: revision_len as u64,
            modified: "9".repeat(revision_len),
        }
    }
    fn metadata_used(s: &RootStatus) -> usize {
        s.metadata_only.iter().map(metadata_cost).sum()
    }
    fn bound_refused(s: &RootStatus, path: &str) -> bool {
        s.gaps
            .iter()
            .any(|g| g.contains("metadata inventory bound reached") && g.ends_with(path))
    }
    // 511 entries of cost 128 plus one of cost 127: one byte below the ceiling.
    fn filled_to_one_byte_below_ceiling() -> RootStatus {
        let mut s = RootStatus::default();
        for i in 0..MAX_METADATA_BYTES / 128 - 1 {
            assert!(admit_metadata(&mut s, bound_entry(i, 53, 11)));
        }
        assert!(admit_metadata(&mut s, bound_entry(9999, 53, 10)));
        assert_eq!(metadata_used(&s), MAX_METADATA_BYTES - 1);
        assert!(s.gaps.is_empty() && !s.coverage_debt);
        s
    }

    #[test]
    fn metadata_refresh_keeps_the_strict_byte_budget_when_revisions_grow_or_shrink() {
        let path = |tag| bound_entry(tag, 53, 11).path;
        // Same-cost refresh at one byte below the ceiling is applied.
        let mut s = filled_to_one_byte_below_ceiling();
        let same = MetadataOnly { size: 42, ..bound_entry(3, 53, 11) };
        assert!(admit_metadata(&mut s, same));
        assert!(s.metadata_only.iter().any(|m| m.path == path(3) && m.size == 42));
        assert_eq!(metadata_used(&s), MAX_METADATA_BYTES - 1);
        assert!(s.gaps.is_empty() && !s.coverage_debt);
        // Growth that would reach the ceiling exactly is refused: the outdated entry is
        // withdrawn, the path is named and the root carries coverage debt.
        let count = s.metadata_only.len();
        assert!(!admit_metadata(&mut s, bound_entry(4, 53, 12)));
        assert!(!s.metadata_only.iter().any(|m| m.path == path(4)));
        assert_eq!(s.metadata_only.len(), count - 1);
        assert_eq!(metadata_used(&s), MAX_METADATA_BYTES - 1 - 128);
        assert!(bound_refused(&s, &path(4)) && s.coverage_debt);
        // Growth that still fits below the ceiling is applied.
        assert!(admit_metadata(&mut s, bound_entry(5, 53, 12)));
        assert!(s.metadata_only.iter().any(|m| m.path == path(5) && m.modified.len() == 12));
        assert_eq!(metadata_used(&s), MAX_METADATA_BYTES - 128);
        // Growth past the ceiling is refused the same way.
        let mut s = filled_to_one_byte_below_ceiling();
        assert!(!admit_metadata(&mut s, bound_entry(6, 53, 13)));
        assert!(!s.metadata_only.iter().any(|m| m.path == path(6)));
        assert!(bound_refused(&s, &path(6)) && s.coverage_debt);
        assert!(metadata_used(&s) < MAX_METADATA_BYTES);
        // Shrinkage at the ceiling is always applied.
        let mut s = filled_to_one_byte_below_ceiling();
        assert!(admit_metadata(&mut s, bound_entry(7, 53, 9)));
        assert!(s.metadata_only.iter().any(|m| m.path == path(7) && m.modified.len() == 9));
        assert_eq!(metadata_used(&s), MAX_METADATA_BYTES - 3);
        assert!(s.gaps.is_empty() && !s.coverage_debt);
    }

    #[test]
    fn metadata_bound_refusal_keeps_the_root_stale_until_a_reconcile_lists_every_entry() {
        let mut s = filled_to_one_byte_below_ceiling();
        // Withdraw the 127-byte entry so exactly 128 bytes remain; a 128-byte entry would
        // reach the ceiling.
        forget_metadata_within(&mut s.metadata_only, Path::new(&bound_entry(9999, 53, 10).path));
        assert_eq!(MAX_METADATA_BYTES - metadata_used(&s), 128);
        let refused_path = bound_entry(8000, 53, 11).path;
        assert!(!admit_metadata(&mut s, bound_entry(8000, 53, 11)));
        assert!(bound_refused(&s, &refused_path));
        assert!(s.gaps.iter().all(|g| !g.contains("4096 reached")), "{:?}", s.gaps);
        assert!(s.coverage_debt);
        // A shorter entry that fits, and later jobs that clear their own gaps, leave the
        // missing entry visible as coverage debt.
        assert!(admit_metadata(&mut s, bound_entry(8001, 53, 10)));
        s.gaps.clear();
        assert!(s.coverage_debt);
        assert!(!s.metadata_only.iter().any(|m| m.path == refused_path));
        // A completed reconcile that could not list an entry keeps the debt; one that
        // listed every entry settles it.
        settle_reconcile_coverage(&mut s, true);
        assert!(s.coverage_debt);
        settle_reconcile_coverage(&mut s, false);
        assert!(!s.coverage_debt);
    }

    #[test]
    fn incomplete_reconcile_restores_unreadable_survivors_but_not_refused_revisions() {
        // (others, target before, target observed, unreadable survivor)
        let cases = [
            // The qualifier's figures: 65,361 bytes of other entries; the target grows
            // from 174 to 175 bytes, which reaches the ceiling, while its obsolete
            // 174-byte revision would still fit during restoration.
            (vec![(128usize, 510usize), (81, 1)], (53, 57), (53, 58), None),
            // An unreadable survivor fits and is restored at its last revision; the
            // target's obsolete revision would also fit beside it but must not return.
            (vec![(128, 509), (98, 1)], (53, 10), (53, 210), Some((53, 11))),
        ];
        for (others, before, observed, survivor) in cases {
            let target = bound_entry(9000, before.0, before.1);
            let grown = bound_entry(9000, observed.0, observed.1);
            let mut fillers = Vec::new();
            for (cost, n) in others {
                for _ in 0..n {
                    let tag = fillers.len();
                    let path_len = if cost == 128 { 53 } else { cost - 65 };
                    fillers.push(bound_entry(tag, path_len, cost - 64 - path_len));
                }
            }
            let mut s = RootStatus::default();
            for e in fillers.iter().cloned().chain([target.clone()]).chain(survivor.map(|(p, r)| bound_entry(9001, p, r))) {
                assert!(admit_metadata(&mut s, e));
            }
            // Reconcile start, as in the serve loop.
            let mut prior = std::mem::take(&mut s.metadata_only);
            for e in fillers.iter().cloned() {
                assert!(observe_metadata(&mut s, &mut prior, e));
            }
            let others_used = metadata_used(&s);
            assert!(others_used + metadata_cost(&grown) >= MAX_METADATA_BYTES);
            assert!(others_used + metadata_cost(&target) < MAX_METADATA_BYTES);
            // The grown target is observed and refused; the survivor is not observed.
            assert!(!observe_metadata(&mut s, &mut prior, grown.clone()));
            restore_unrefreshed_metadata(&mut s, prior);
            assert!(
                !s.metadata_only.iter().any(|m| m.path == target.path),
                "neither the refused nor the obsolete revision is listed"
            );
            assert!(bound_refused(&s, &target.path) && s.coverage_debt);
            if let Some((p, r)) = survivor {
                let kept = bound_entry(9001, p, r);
                assert!(s.metadata_only.iter().any(|m| m.path == kept.path && m.modified == kept.modified));
            }
            assert!(metadata_used(&s) < MAX_METADATA_BYTES);
        }
    }

    #[test]
    fn refused_refresh_stays_withdrawn_through_repeated_interrupted_reconciles_until_quiet_recovery() {
        // Steps follow the serve loop: Start moves the listing into `prior`, each Metadata
        // event is observed, a confirmed deletion leaves both lists, and End restores
        // `prior` only when the reconcile is incomplete.
        let target = |rev| bound_entry(4, 53, rev);
        let (survivor, deleted) = (bound_entry(5, 53, 11), bound_entry(6, 53, 11));
        let refreshed = MetadataOnly { size: 99, ..bound_entry(7, 53, 11) };
        let key = |m: &MetadataOnly| (m.path.clone(), m.size, m.modified.clone());
        let mut s = filled_to_one_byte_below_ceiling();
        // On disk, one entry was refreshed at the same cost and one was deleted. Until
        // recovery the target has grown and the survivor cannot be read.
        let on_disk: Vec<MetadataOnly> = s
            .metadata_only
            .iter()
            .filter(|m| m.path != deleted.path)
            .map(|m| if m.path == refreshed.path { refreshed.clone() } else { m.clone() })
            .collect();
        let readable: Vec<MetadataOnly> = on_disk
            .iter()
            .filter(|m| m.path != target(11).path && m.path != survivor.path)
            .cloned()
            .collect();
        let readable_cost: usize = readable.iter().map(metadata_cost).sum();
        // The grown revision cannot be listed beside the readable entries, while the
        // obsolete one would still fit beside them and the restored survivor.
        assert!(readable_cost + metadata_cost(&target(300)) >= MAX_METADATA_BYTES);
        assert!(readable_cost + metadata_cost(&survivor) + metadata_cost(&target(11)) < MAX_METADATA_BYTES);
        for interruption in 0..2 {
            let mut prior = std::mem::take(&mut s.metadata_only);
            let mut metadata_refused = false;
            for m in &readable {
                assert!(observe_metadata(&mut s, &mut prior, m.clone()), "interruption {interruption}");
            }
            if interruption == 0 {
                forget_deleted_metadata(&mut s, &mut prior, Path::new(&deleted.path));
            }
            // The grown target is observed and refused; the survivor reports a gap instead
            // of metadata, so it is not observed.
            if !observe_metadata(&mut s, &mut prior, target(300)) {
                metadata_refused = true;
            }
            assert!(metadata_refused);
            restore_unrefreshed_metadata(&mut s, prior);
            let listed = |p: &str| s.metadata_only.iter().find(|m| m.path == p).map(key);
            assert_eq!(listed(&target(11).path), None, "interruption {interruption}");
            assert!(bound_refused(&s, &target(11).path) && s.coverage_debt);
            assert_eq!(listed(&survivor.path), Some(key(&survivor)));
            assert_eq!(listed(&refreshed.path), Some(key(&refreshed)));
            assert_eq!(listed(&deleted.path), None);
            assert_eq!(s.metadata_only.len(), readable.len() + 1);
            assert_eq!(metadata_used(&s), readable_cost + metadata_cost(&survivor));
            // A later job clears its own gaps; the debt remains.
            s.gaps.clear();
            assert!(s.coverage_debt);
        }
        // The target shrinks back and the survivor becomes readable: a quiet reconcile
        // observes every entry on disk, lists exactly the disk and settles the debt.
        let mut prior = std::mem::take(&mut s.metadata_only);
        for m in &on_disk {
            assert!(observe_metadata(&mut s, &mut prior, m.clone()));
        }
        assert!(prior.is_empty(), "a complete reconcile observed every saved entry");
        settle_reconcile_coverage(&mut s, false);
        let mut listed: Vec<_> = s.metadata_only.iter().map(key).collect();
        let mut expected: Vec<_> = on_disk.iter().map(key).collect();
        listed.sort();
        expected.sort();
        assert_eq!(listed, expected);
        assert!(metadata_used(&s) < MAX_METADATA_BYTES);
        assert!(s.gaps.is_empty() && !s.coverage_debt);
    }

    #[test]
    fn confirmed_instance_admission_retires_its_refused_metadata_now_and_on_restore() {
        // Steps follow the serve loop: a refused admission sends Metadata, a successful
        // view sends LedgerVisible naming the instance, and End restores `prior` only when
        // a reconcile is incomplete.
        let entry = |path: &str, size: u64, modified: &str| MetadataOnly {
            path: path.into(),
            size,
            modified: modified.into(),
        };
        let recovered = concat!("X", ":/ledgers/a/instance.json");
        let unreadable = entry(concat!("X", ":/ledgers/b/instance.json"), 90, "b1");
        let key = entry(concat!("X", ":/keys/one.key"), 1, "k1");
        let listed = |s: &RootStatus| {
            let mut v: Vec<_> = s.metadata_only.iter().map(|m| (m.path.clone(), m.size, m.modified.clone())).collect();
            v.sort();
            v
        };
        let expected = |entries: &[&MetadataOnly]| {
            let mut v: Vec<_> = entries.iter().map(|m| (m.path.clone(), m.size, m.modified.clone())).collect();
            v.sort();
            v
        };
        // Scoped recovery: the refusal listed the instance, a job failure left debt, and
        // the successful view retires only that instance's entry.
        let mut s = RootStatus::default();
        let mut prior = Vec::new();
        for m in [entry(recovered, 90, "r1"), unreadable.clone(), key.clone()] {
            assert!(observe_metadata(&mut s, &mut prior, m));
        }
        s.coverage_debt = true;
        retire_admitted_instance(&mut s, &mut prior, recovered.into());
        assert_eq!(listed(&s), expected(&[&unreadable, &key]));
        assert!(s.coverage_debt, "a confirmed admission settles no coverage debt");
        // A later refusal of the same instance is listed again at its new revision.
        assert!(observe_metadata(&mut s, &mut prior, entry(recovered, 91, "r2")));
        assert_eq!(listed(&s), expected(&[&entry(recovered, 91, "r2"), &unreadable, &key]));
        // An interrupted reconcile admits the instance, cannot read the other instance and
        // re-observes the key file: only the unreadable survivor is restored, never the
        // admitted instance's obsolete entry.
        let mut prior = std::mem::take(&mut s.metadata_only);
        assert!(observe_metadata(&mut s, &mut prior, key.clone()));
        retire_admitted_instance(&mut s, &mut prior, recovered.into());
        restore_unrefreshed_metadata(&mut s, prior);
        assert_eq!(listed(&s), expected(&[&unreadable, &key]));
        // Admitting an instance that has no entry leaves an interrupted reconcile's
        // restoration unchanged.
        let mut prior = std::mem::take(&mut s.metadata_only);
        retire_admitted_instance(&mut s, &mut prior, concat!("X", ":/ledgers/c/instance.json").into());
        restore_unrefreshed_metadata(&mut s, prior);
        assert_eq!(listed(&s), expected(&[&unreadable, &key]));
        assert!(s.coverage_debt);
    }

    #[test]
    fn incomplete_reconcile_keeps_unrefreshed_metadata_and_drops_only_deletions() {
        let root = test_dir("metadata-retention");
        let base = path_spelling::cli_path(&fs::canonicalize(&root).unwrap());
        let entry = |name: &str, size: u64, modified: &str| MetadataOnly {
            path: format!("{base}/{name}"),
            size,
            modified: modified.into(),
        };
        let listed = |s: &RootStatus| {
            let mut v: Vec<(String, u64, String)> = s
                .metadata_only
                .iter()
                .map(|m| (m.path.clone(), m.size, m.modified.clone()))
                .collect();
            v.sort();
            v
        };
        for complete in [false, true] {
            let mut s = RootStatus::default();
            for m in [
                entry("locked/survivor.key", 10, "t1"),
                entry("refreshed.key", 5, "t1"),
                entry("gone-dir/child.key", 1, "t1"),
            ] {
                admit_metadata(&mut s, m);
            }
            // Reconcile start, as in the serve loop.
            let mut prior = std::mem::take(&mut s.metadata_only);
            // The reconcile re-observes one entry, proves a directory gone, and cannot
            // read the survivor (it reports a gap instead of metadata).
            admit_metadata(&mut s, entry("refreshed.key", 6, "t2"));
            let gone = PathBuf::from(format!("{base}/gone-dir"));
            forget_metadata_within(&mut s.metadata_only, &gone);
            forget_metadata_within(&mut prior, &gone);
            if !complete {
                restore_unrefreshed_metadata(&mut s, prior);
            }
            let mut expected = vec![(format!("{base}/refreshed.key"), 6, "t2".to_string())];
            if !complete {
                expected.push((format!("{base}/locked/survivor.key"), 10, "t1".to_string()));
            }
            expected.sort();
            assert_eq!(listed(&s), expected, "complete={complete}");
            assert!(s.gaps.is_empty());
        }
        let _ = fs::remove_dir_all(&root);
        // Restoration obeys the strict byte ceiling (total cost stays below it). Entries
        // use fixed spellings with exact costs, so the fixture location cannot move the
        // boundary.
        let sized = |tag: usize, cost: usize| {
            let prefix = format!(concat!("X", ":/bound/{tag:04}-"), tag = tag);
            let path_len = cost - 64 - 1;
            assert!(path_len >= prefix.len(), "cost {cost} too small for a tagged spelling");
            MetadataOnly {
                path: format!("{prefix}{}", "p".repeat(path_len - prefix.len())),
                size: 1,
                modified: "t".into(),
            }
        };
        assert_eq!(metadata_cost(&sized(0, 128)), 128);
        let used = |s: &RootStatus| s.metadata_only.iter().map(metadata_cost).sum::<usize>();
        let refused = |s: &RootStatus| s.gaps.iter().any(|g| g.contains("metadata inventory bound"));
        let mut s = RootStatus::default();
        let fill = MAX_METADATA_BYTES / 128 - 1;
        for i in 0..fill {
            admit_metadata(&mut s, sized(i, 128));
        }
        assert_eq!(s.metadata_only.len(), fill);
        assert!(fill <= MAX_METADATA_ENTRIES && !refused(&s));
        let remaining = MAX_METADATA_BYTES - used(&s);
        assert_eq!(remaining, 128);
        // An entry that would reach the ceiling exactly is refused with a bound gap.
        restore_unrefreshed_metadata(&mut s, vec![sized(9000, remaining)]);
        assert_eq!(s.metadata_only.len(), fill);
        assert!(refused(&s));
        // A longer refusal does not stop a shorter entry that stays below the ceiling.
        s.gaps.clear();
        restore_unrefreshed_metadata(&mut s, vec![sized(9001, remaining + 50), sized(9002, remaining - 1)]);
        assert!(refused(&s), "the longer entry is still refused");
        assert_eq!(s.metadata_only.len(), fill + 1);
        assert_eq!(used(&s), MAX_METADATA_BYTES - 1);
        assert!(s.metadata_only.iter().any(|m| m.path.starts_with(concat!("X", ":/bound/9002-"))));
        assert!(!s.metadata_only.iter().any(|m| m.path.starts_with(concat!("X", ":/bound/9000-")) || m.path.starts_with(concat!("X", ":/bound/9001-"))));
        // With one byte left, even the smallest entry is refused, and refreshing an
        // entry already listed needs no room.
        s.gaps.clear();
        restore_unrefreshed_metadata(&mut s, vec![sized(9003, 79)]);
        assert!(refused(&s));
        assert_eq!(s.metadata_only.len(), fill + 1);
        s.gaps.clear();
        admit_metadata(&mut s, MetadataOnly { size: 7, ..sized(0, 128) });
        assert!(!refused(&s));
        assert_eq!(s.metadata_only.len(), fill + 1);
        assert!(s.metadata_only.iter().any(|m| m.path == sized(0, 128).path && m.size == 7));
        assert!(used(&s) < MAX_METADATA_BYTES);
    }

    #[cfg(windows)]
    #[test]
    fn short_and_long_deletion_of_unparked_metadata_only_entries_keeps_status_accurate() {
        use crate::collector::deletion_verification_tests::{has_deny, icacls, DenyGuard};
        let root = test_dir("metadata-short-delete");
        let dir = root.join("keys");
        fs::create_dir(&dir).unwrap();
        let names = ["metadata-one.key", "metadata-two.key", "metadata-three.key", "metadata-four.key"];
        for n in names {
            fs::write(dir.join(n), "secret-shaped, metadata only").unwrap();
        }
        let canon_root = fs::canonicalize(&root).unwrap();
        let cdir = fs::canonicalize(&dir).unwrap();
        let long = |n: &str| path_spelling::cli_path(&cdir.join(n));
        let short_or = |n: &str, fallback: &str| {
            short_spelling(&cdir.join(n)).unwrap_or_else(|| cdir.join(fallback))
        };
        // Nothing is indexed or parked: these entries exist only in the metadata listing.
        let engine = Engine::new(MIB).unwrap();
        let mut s = RootStatus::default();
        let mut prior = Vec::new();
        let entry = |path: String| MetadataOnly {
            path: metadata_spelling(path),
            size: 1,
            modified: "t".into(),
        };
        for n in &names[..3] {
            admit_metadata(&mut s, entry(long(n)));
        }
        // An entry observed under its short spelling is kept at its long spelling, so a
        // later observation by either spelling refreshes the same entry.
        let four_short = short_or("metadata-four.key", "METADA~4.KEY");
        if four_short.file_name() != Some("metadata-four.key".as_ref()) && four_short.exists() {
            admit_metadata(&mut s, entry(path_spelling::cli_path(&four_short)));
        } else {
            admit_metadata(&mut s, entry(long("metadata-four.key")));
        }
        admit_metadata(&mut s, entry(long("metadata-four.key")));
        let listed = |s: &RootStatus| {
            let mut v: Vec<String> = s.metadata_only.iter().map(|m| m.path.clone()).collect();
            v.sort();
            v
        };
        let mut expected: Vec<String> = names.iter().map(|n| long(n)).collect();
        expected.sort();
        assert_eq!(listed(&s), expected);

        // Long-name deletion.
        fs::remove_file(cdir.join("metadata-one.key")).unwrap();
        let resolved = deleted_spellings(&engine, "r", &canon_root, &long("metadata-one.key"), &deletion_candidates(&s));
        for p in &resolved.spellings {
            forget_deleted_metadata(&mut s, &mut prior, Path::new(p));
        }
        expected.retain(|p| *p != long("metadata-one.key"));
        assert_eq!(listed(&s), expected);

        // Short-name deletion of an unparked entry while a sibling is unreadable.
        let sid = current_user_sid().unwrap();
        let two_short = short_or("metadata-two.key", "METADA~2.KEY");
        {
            let _guard = DenyGuard {
                sid: sid.clone(),
                targets: vec![cdir.join("metadata-three.key"), cdir.clone()],
            };
            icacls(&cdir.join("metadata-three.key"), &["/deny", &format!("*{sid}:(RA)")]).unwrap();
            icacls(&cdir, &["/deny", &format!("*{sid}:(RD)")]).unwrap();
            if two_short.exists() {
                fs::remove_file(&two_short).unwrap();
            } else {
                fs::remove_file(cdir.join("metadata-two.key")).unwrap();
            }
            assert!(fs::symlink_metadata(cdir.join("metadata-three.key"))
                .is_err_and(|e| e.kind() != std::io::ErrorKind::NotFound));
            let resolved = deleted_spellings(
                &engine,
                "r",
                &canon_root,
                &path_spelling::cli_path(&two_short),
                &deletion_candidates(&s),
            );
            assert!(resolved.spellings.contains(&long("metadata-two.key")), "{resolved:?}");
            assert!(!resolved.spellings.contains(&long("metadata-three.key")), "{resolved:?}");
            assert!(!resolved.spellings.contains(&long("metadata-four.key")), "{resolved:?}");
            assert_eq!(
                resolved.unverified.iter().map(|p| path_spelling::cli_path(p)).collect::<Vec<_>>(),
                vec![long("metadata-three.key")],
                "{resolved:?}"
            );
            for p in &resolved.spellings {
                forget_deleted_metadata(&mut s, &mut prior, Path::new(p));
            }
        }
        assert!(!has_deny(&cdir) && !has_deny(&cdir.join("metadata-three.key")));
        expected.retain(|p| *p != long("metadata-two.key"));
        // The unreadable sibling and the surviving sibling both stay listed.
        assert_eq!(listed(&s), expected);

        // A confirmed deletion seen by an incomplete reconcile is not restored with the
        // entries that reconcile could not refresh.
        prior = std::mem::take(&mut s.metadata_only);
        fs::remove_file(cdir.join("metadata-four.key")).unwrap();
        forget_deleted_metadata(&mut s, &mut prior, Path::new(&long("metadata-four.key")));
        restore_unrefreshed_metadata(&mut s, prior);
        assert_eq!(listed(&s), vec![long("metadata-three.key")]);
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn short_spelling_expands_to_the_entry_itself_without_following_links() {
        let root = test_dir("expand-short");
        let target = root.join("elsewhere-target");
        fs::create_dir(&target).unwrap();
        let croot = fs::canonicalize(&root).unwrap();
        let link = croot.join("junction-to-elsewhere");
        child_io::output_bounded(
            child_io::system_command("cmd.exe")
                .unwrap()
                .args(["/D", "/C", "mklink", "/J"])
                .arg(&link)
                .arg(&target),
            64 * 1024,
            Duration::from_secs(15),
            &|| false,
        )
        .unwrap();
        fs::write(link.join("long-file-name.key"), "x").unwrap();
        let long_file = croot.join("junction-to-elsewhere").join("long-file-name.key");
        if let Some(short_link) = short_spelling(&link) {
            let through = short_link.join("long-file-name.key");
            assert_eq!(metadata_spelling(path_spelling::cli_path(&through)), path_spelling::cli_path(&long_file));
            assert_eq!(metadata_spelling(path_spelling::cli_path(&short_link)), path_spelling::cli_path(&link));
        }
        if let Some(short_file) = short_spelling(&long_file) {
            assert_eq!(metadata_spelling(path_spelling::cli_path(&short_file)), path_spelling::cli_path(&long_file));
        }
        // Long spellings and unresolvable short spellings are kept as given.
        assert_eq!(metadata_spelling(path_spelling::cli_path(&long_file)), path_spelling::cli_path(&long_file));
        let vanished = path_spelling::cli_path(&croot.join("GONE~1.KEY"));
        assert_eq!(metadata_spelling(vanished.clone()), vanished);
        fs::remove_dir(&link).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unreadable_entry_is_never_resolved_as_deleted() {
        let root = test_dir("short-delete-unverified");
        let dir = root.join("notes");
        fs::create_dir(&dir).unwrap();
        let base = path_spelling::cli_path(&fs::canonicalize(&dir).unwrap());
        let gone = format!("{base}/long-name-gone.md");
        // Metadata for this recorded spelling fails with an error other than NotFound.
        let unreadable = format!("{base}/bad*name.md");
        let mut engine = Engine::new(MIB).unwrap();
        for spelled in [&gone, &unreadable] {
            let id = format!("document:{}", path_spelling::normalized(Path::new(spelled)));
            engine.upsert(doc_record(&id, Path::new(spelled), "body")).unwrap();
        }
        let err = fs::symlink_metadata(&unreadable).unwrap_err();
        assert_ne!(err.kind(), std::io::ErrorKind::NotFound, "{err}");
        let resolved = deleted_spellings(
            &engine,
            "r",
            &root,
            &format!("{base}/LONG-N~1.MD"),
            &[unreadable.clone()],
        );
        assert!(resolved.spellings.contains(&gone), "{resolved:?}");
        assert!(!resolved.spellings.contains(&unreadable), "{resolved:?}");
        assert_eq!(
            resolved
                .unverified
                .iter()
                .map(|p| path_spelling::cli_path(p))
                .collect::<Vec<_>>(),
            vec![unreadable.clone()]
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parked_document_deleted_through_short_alias_leaves_no_parked_entry() {
        let root = test_dir("short-delete-parked");
        let dir = root.join("notes");
        fs::create_dir(&dir).unwrap();
        let indexed = dir.join("long-name-indexed.md");
        let unindexed = dir.join("long-name-unindexed.md");
        let unrelated = dir.join("long-name-unrelated.md");
        for p in [&indexed, &unindexed, &unrelated] {
            fs::write(p, "body").unwrap();
        }
        let long = |p: &Path| path_spelling::cli_path(&fs::canonicalize(p).unwrap());
        let (indexed_c, unindexed_c, unrelated_c) = (long(&indexed), long(&unindexed), long(&unrelated));
        let mut engine = Engine::new(MIB).unwrap();
        let id = format!("document:{}", path_spelling::normalized(Path::new(&indexed_c)));
        engine.upsert(doc_record(&id, Path::new(&indexed_c), "old revision")).unwrap();
        // Both failed earlier and were parked at their long spelling; one was never indexed.
        let mut s = RootStatus::default();
        for spelled in [&indexed_c, &unindexed_c, &unrelated_c] {
            s.park(Path::new(spelled));
        }
        let mut deleted_in_job = HashSet::new();
        for (target, fallback) in [(&indexed, "LONG-N~1.MD"), (&unindexed, "LONG-N~2.MD")] {
            let short = match short_spelling(target) {
                Some(short) => {
                    fs::remove_file(&short).unwrap();
                    short
                }
                None => {
                    fs::remove_file(target).unwrap();
                    dir.join(fallback)
                }
            };
            assert!(!target.exists());
            let parked: Vec<String> = s.parked_spellings().map(str::to_owned).collect();
            let resolved = deleted_spellings(
                &engine,
                "r",
                &root,
                &path_spelling::cli_path(&short),
                &parked,
            );
            assert!(resolved.unverified.is_empty(), "{resolved:?}");
            settle_deleted_parked(&mut s, &resolved.spellings, &mut deleted_in_job);
            // A failing job for the short spelling does not re-park the applied deletion.
            park_failed_paths(&mut s, &[short.clone()], &deleted_in_job);
        }
        let left: Vec<_> = s.parked_spellings().collect();
        assert_eq!(left, vec![unrelated_c.as_str()], "only the surviving failure stays parked");
        assert_eq!(s.parked_total, 1);
        // An unrelated failed path is still parked by its long spelling.
        park_failed_paths(&mut s, &[unrelated.clone()], &deleted_in_job);
        assert_eq!(s.parked_total, 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unrelated_deletion_keeps_ledger_projection_while_ledger_sources_revoke() {
        let dir = test_dir("ledger-relevance");
        let indexed_account = dir.join("acct.v2");
        let known_account = dir.join("other.d");
        let present_doc = dir.join("present.md");
        let present_dir = dir.join("present-dir");
        fs::write(&present_doc, "body").unwrap();
        fs::create_dir(&present_dir).unwrap();
        let mut engine = Engine::new(MIB).unwrap();
        engine
            .upsert(Record {
                source_id: "ledger:acct:s".into(),
                kind: "ledger".into(),
                root: "r".into(),
                locator: Locator::Ledger {
                    ledger: path_spelling::cli_path(&indexed_account.join("ledger.json")),
                    seq: 1,
                    entry_id: "E-1".into(),
                },
                revision: "1".into(),
                view: "index".into(),
                text: "ledger words".into(),
                source: "s".into(),
                instance: path_spelling::cli_path(&indexed_account.join("instance.json")),
                supersedes: vec![],
            })
            .unwrap();
        let mut known = KnownInstances::default();
        known.insert("r", known_account.join("instance.json")).unwrap();
        for (p, relevant) in [
            (dir.join("notes.swp"), false),
            (dir.join("notes.md"), false),
            (dir.join("lock.tmp"), false),
            (dir.join("ledger.journal.jsonl"), true),
            (dir.join("instance.json"), true),
            (dir.join("INSTAN~1.JSO"), true),
            (dir.join("accounts"), true),
            (indexed_account.clone(), true),
            (known_account.clone(), true),
            (present_doc.clone(), false),
            (present_dir.clone(), true),
        ] {
            assert_eq!(
                ledger_relevant_change(&p, "r", &engine, &known, &mut HashMap::new()),
                relevant,
                "{}",
                p.display()
            );
        }
        assert!(!ledger_relevant_change(
            &indexed_account,
            "other-root",
            &engine,
            &KnownInstances::default(),
            &mut HashMap::new()
        ));
        // The cached ledger state answers repeated lookups within one pass.
        let mut cache = HashMap::new();
        assert!(ledger_relevant_change(&indexed_account, "r", &engine, &known, &mut cache));
        assert!(!ledger_relevant_change(&dir.join("x.tmp"), "r", &engine, &known, &mut cache));
        assert!(cache["r"].contains(&policy::normalized(&known_account)));
        assert!(!cache["r"].contains(&policy::normalized(&dir.join("acct"))));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn neutral_upsert_cannot_replace_collector_owned_document_content() {
        let root = test_dir("neutral-owner");
        let doc = root.join("owned.md");
        fs::write(&doc, "collector body").unwrap();
        let canonical = fs::canonicalize(&doc).unwrap();
        let c = fixture_config(vec![Root {
            id: "r".into(),
            path: root.clone(),
        }]);
        let statuses = HashMap::from([("r".to_owned(), RootStatus::default())]);
        let collector_id = format!("document:{}", path_spelling::normalized(&canonical));
        let mut forged = doc_record(&collector_id, &canonical, "neutral replacement");
        assert!(admit_neutral_upsert(&mut forged, &c, &statuses)
            .unwrap_err()
            .to_string()
            .contains("collector-owned"));
        let mut ledger_ns = doc_record("ledger:x:y", &canonical, "neutral replacement");
        assert!(admit_neutral_upsert(&mut ledger_ns, &c, &statuses).is_err());
        let mut neutral = doc_record("producer-note", &doc, "producer text");
        admit_neutral_upsert(&mut neutral, &c, &statuses).unwrap();
        assert!(matches!(
            &neutral.locator,
            Locator::Document { path, .. } if *path == path_spelling::cli_path(&canonical)
        ));
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    fn real_record() -> State {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        State {
            address: listener.local_addr().unwrap().to_string(),
            capability: windows::capability().unwrap(),
            pid: std::process::id(),
            protocol: 1,
        }
    }
    #[cfg(windows)]
    fn gone_pid() -> u32 {
        let mut child = child_io::system_command("cmd.exe")
            .unwrap()
            .args(["/D", "/C", "exit", "0"])
            .spawn()
            .unwrap();
        let pid = child.id();
        child.wait().unwrap();
        assert!(!windows::process_alive(pid).unwrap());
        pid
    }

    #[cfg(windows)]
    fn plant_unrelated_siblings(path: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let planted: Vec<(PathBuf, Vec<u8>)> = [".lock", ".new", ".tmp"]
            .iter()
            .map(|suffix| (sibling(path, suffix), format!("unrelated {suffix} bytes").into_bytes()))
            .collect();
        for (p, bytes) in &planted {
            fs::write(p, bytes).unwrap();
        }
        planted
    }
    #[cfg(windows)]
    fn assert_siblings_kept(planted: &[(PathBuf, Vec<u8>)]) {
        for (p, bytes) in planted {
            assert_eq!(&fs::read(p).unwrap(), bytes, "{} changed", p.display());
        }
    }
    #[cfg(windows)]
    fn staging_leftovers(path: &Path) -> Vec<PathBuf> {
        let prefix = format!("{}.", path.file_name().unwrap().to_string_lossy());
        fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                let n = p.file_name().unwrap().to_string_lossy().into_owned();
                n.starts_with(&prefix) && n.ends_with(".new") && n != format!("{prefix}new")
            })
            .collect()
    }

    #[cfg(windows)]
    #[test]
    fn discovery_takes_over_only_proven_stale_records_and_keeps_everything_else() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = test_dir("discovery-ownership");
        let path = dir.join("state.json");
        let planted = plant_unrelated_siblings(&path);
        let next = real_record();
        let own = serde_json::to_vec(&next).unwrap();
        let dead = gone_pid();
        let stale = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut v = serde_json::to_value(State { pid: dead, ..real_record() }).unwrap();
            f(&mut v);
            serde_json::to_vec(&v).unwrap()
        };
        let cut = |marker: &str, extra: &str| {
            let at = own.windows(marker.len()).position(|w| w == marker.as_bytes()).unwrap();
            let mut b = own[..at + marker.len()].to_vec();
            b.extend_from_slice(extra.as_bytes());
            b
        };
        // Bytes alone cannot prove ownership: every one of these is refused and kept.
        for ambiguous in [
            vec![],
            vec![0u8; own.len()],
            own[..1].to_vec(),
            own[..own.len() / 2].to_vec(),
            own[..own.len() - 1].to_vec(),
            cut("127.0.0.1:", "65536\",\"capability\":\""),
            cut("127.0.0.1:", "00380\",\"capability\":\""),
            cut("\"pid\":", "9999999999,\"protocol\":"),
            b"{\"address\":\"unrelated text".to_vec(),
            b"{\"address\":\"127.0.0.1:1\",\"pid\":".to_vec(),
            b"{\"other\":1}".to_vec(),
            b"not json".to_vec(),
            [own.clone(), b"x".to_vec()].concat(),
            stale(&|v| v["protocol"] = 2.into()),
            stale(&|v| v["address"] = "10.0.0.1:5".into()),
            serde_json::to_vec(&next).unwrap(),
            // Complete and parseable, but impossible for the writer.
            stale(&|v| v["capability"] = "".into()),
            stale(&|v| v["capability"] = "0".repeat(63).into()),
            stale(&|v| v["capability"] = "0".repeat(65).into()),
            stale(&|v| v["capability"] = "A".repeat(64).into()),
            stale(&|v| v["capability"] = "g".repeat(64).into()),
            stale(&|v| v["address"] = "127.0.0.1:0".into()),
            stale(&|v| v["address"] = "127.0.0.2:5".into()),
            stale(&|v| v["address"] = "[::1]:5".into()),
            stale(&|v| v["address"] = "localhost:5".into()),
            stale(&|v| v["address"] = "127.0.0.1:080".into()),
            stale(&|v| v["address"] = "127.000.0.1:80".into()),
            stale(&|v| v["pid"] = 0.into()),
            stale(&|v| v["extra"] = 1.into()),
            // A possible record in a spelling the writer never emits.
            serde_json::to_vec_pretty(&serde_json::from_slice::<serde_json::Value>(&stale(&|_| {})).unwrap()).unwrap(),
            [b" ".to_vec(), stale(&|_| {})].concat(),
            [stale(&|_| {}), b"\n".to_vec()].concat(),
            String::from_utf8(stale(&|_| {})).unwrap().replacen("\"pid\"", "\"p\\u0069d\"", 1).into_bytes(),
            {
                let v: serde_json::Value = serde_json::from_slice(&stale(&|_| {})).unwrap();
                format!(
                    "{{\"capability\":{},\"address\":{},\"pid\":{},\"protocol\":1}}",
                    v["capability"], v["address"], v["pid"]
                )
                .into_bytes()
            },
        ] {
            fs::write(&path, &ambiguous).unwrap();
            assert!(
                write_state(&path, &next).is_err(),
                "{}",
                String::from_utf8_lossy(&ambiguous)
            );
            assert_eq!(fs::read(&path).unwrap(), ambiguous);
        }
        // The reason names the impossible field, and refusal precedes any liveness probe.
        fs::write(&path, stale(&|v| v["capability"] = "".into())).unwrap();
        assert!(write_state(&path, &next).unwrap_err().to_string().contains("capability"));
        fs::write(&path, stale(&|v| v["address"] = "127.0.0.1:0".into())).unwrap();
        assert!(write_state(&path, &next).unwrap_err().to_string().contains("address"));
        // A reader holding the record exclusively, and a starter holding the lock, refuse.
        let proven = stale(&|_| {});
        fs::write(&path, &proven).unwrap();
        {
            let _held = fs::OpenOptions::new().read(true).share_mode(0).open(&path).unwrap();
            assert!(write_state(&path, &next).is_err());
        }
        let (held_tx, held_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let holder_path = path.clone();
        let holder = std::thread::spawn(move || {
            let _lock = StartLock::acquire(&holder_path).unwrap();
            held_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        held_rx.recv().unwrap();
        assert!(write_state(&path, &next)
            .unwrap_err()
            .to_string()
            .contains("discovery lock"));
        release_tx.send(()).unwrap();
        holder.join().unwrap();
        assert_eq!(fs::read(&path).unwrap(), proven);
        // Proven stale state, and an absent path, are published completely.
        write_state(&path, &next).unwrap();
        assert_eq!(fs::read(&path).unwrap(), own);
        fs::remove_file(&path).unwrap();
        write_state(&path, &next).unwrap();
        assert_eq!(fs::read(&path).unwrap(), own);
        // Files beside the state path were never opened for writing or removed.
        assert_siblings_kept(&planted);
        assert!(staging_leftovers(&path).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn interrupted_publication_leaves_absent_prior_or_complete_state() {
        let dir = test_dir("discovery-publication");
        let path = dir.join("state.json");
        let planted = plant_unrelated_siblings(&path);
        let next = real_record();
        let own = serde_json::to_vec(&next).unwrap();
        let prior = serde_json::to_vec(&State {
            pid: gone_pid(),
            ..real_record()
        })
        .unwrap();
        for point in ["staged-empty", "staged-complete"] {
            for before in [None, Some(prior.clone())] {
                let _ = fs::remove_file(&path);
                if let Some(bytes) = &before {
                    fs::write(&path, bytes).unwrap();
                }
                INTERRUPT_AT.with(|at| at.set(Some(point)));
                let crashed = std::panic::catch_unwind(|| write_state(&path, &next));
                INTERRUPT_AT.with(|at| at.set(None));
                assert!(crashed.is_err(), "{point}");
                match &before {
                    None => assert!(!path.exists(), "{point}: fresh start left a state file"),
                    Some(bytes) => assert_eq!(&fs::read(&path).unwrap(), bytes, "{point}"),
                }
                // Only this attempt's own uniquely named staging file can remain.
                let leftovers = staging_leftovers(&path);
                assert_eq!(leftovers.len(), 1, "{point}: {leftovers:?}");
                // The same-path restart publishes the complete record and leaves the
                // crashed attempt's file and every unrelated sibling untouched.
                write_state(&path, &next).unwrap();
                assert_eq!(fs::read(&path).unwrap(), own, "{point}");
                assert_eq!(staging_leftovers(&path), leftovers, "{point}");
                assert_siblings_kept(&planted);
                for leftover in leftovers {
                    fs::remove_file(leftover).unwrap();
                }
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn one_roots_saturation_never_signals_loss_or_delay_for_another_root() {
        let a = test_dir("iso-root-a");
        let b = test_dir("iso-root-b");
        let mut c = fixture_config(vec![
            Root {
                id: "a".into(),
                path: a.clone(),
            },
            Root {
                id: "b".into(),
                path: b.clone(),
            },
        ]);
        let own = a.join("own-artifacts");
        fs::create_dir(&own).unwrap();
        c.exclude_paths = vec![own.clone()];
        let stop = Arc::new(AtomicBool::new(false));
        // One slot per root: A saturates its own channel immediately.
        let (mut watches, failed) = start_root_watches(&c, &stop, 1);
        assert!(failed.is_empty(), "{failed:?}");
        let lost = |w: &[RootWatch], id: &str| {
            w.iter()
                .find(|(r, _, _)| r == id)
                .unwrap()
                .1
                .lost
                .load(Ordering::Relaxed)
        };
        // Prime both watches: writes before the first read is armed are not reported.
        for (id, dir) in [("a", &a), ("b", &b)] {
            let rx = &watches.iter().find(|(r, _, _)| r == id).unwrap().2;
            let prime = dir.join("prime.md");
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut armed = false;
            while Instant::now() < deadline && !armed {
                fs::write(&prime, "prime").unwrap();
                armed = rx.recv_timeout(Duration::from_millis(100)).is_ok();
            }
            assert!(armed, "watch {id} never armed");
            std::thread::sleep(Duration::from_millis(300));
            while rx.try_recv().is_ok() {}
        }
        let churn: Vec<PathBuf> = (0..200).map(|i| a.join(format!("churn-{i:03}.md"))).collect();
        // Notifications may name an entry by its 8.3 alias; compare canonical spellings.
        let canonical = |p: &Path| fs::canonicalize(p).map(|c| path_spelling::normalized(&c)).ok();
        for p in &churn {
            fs::write(p, "A churn").unwrap();
            fs::write(own.join("artifact.md"), "excluded").unwrap();
            std::thread::sleep(Duration::from_millis(2));
        }
        std::thread::sleep(Duration::from_millis(600));
        assert!(!lost(&watches, "a"), "A's permitted paths are carried, not dropped");
        assert!(!lost(&watches, "b"));
        // B is delivered while A stays saturated and undrained.
        let visible = b.join("visible.md");
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut delivered = false;
        while Instant::now() < deadline && !delivered {
            fs::write(&visible, "B body").unwrap();
            let rx_b = &watches.iter().find(|(r, _, _)| r == "b").unwrap().2;
            if let Ok(change) = rx_b.recv_timeout(Duration::from_millis(100)) {
                assert_eq!(change.root, "b");
                delivered = change.paths.contains(&visible);
            }
        }
        assert!(delivered, "B's notification must not wait on A");
        assert!(!lost(&watches, "b"));
        // Draining A then delivers every carried A path; excluded paths never appear.
        let rx_a = &watches.iter().find(|(r, _, _)| r == "a").unwrap().2;
        let mut seen = HashSet::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let expected: HashSet<String> = churn.iter().filter_map(|p| canonical(p)).collect();
        assert_eq!(expected.len(), churn.len());
        while Instant::now() < deadline && !expected.is_subset(&seen) {
            if let Ok(change) = rx_a.recv_timeout(Duration::from_millis(100)) {
                assert_eq!(change.root, "a");
                assert!(change.paths.iter().all(|p| !policy::within(p, &own)));
                seen.extend(change.paths.iter().filter_map(|p| canonical(p)));
            }
        }
        let missing: Vec<_> = expected.difference(&seen).take(5).collect();
        assert!(
            expected.is_subset(&seen),
            "carried A paths were lost: {} missing, lost={}, e.g. {missing:?}",
            expected.difference(&seen).count(),
            lost(&watches, "a")
        );
        assert!(!lost(&watches, "a"));
        stop.store(true, Ordering::Relaxed);
        for (_, w, _) in &mut watches {
            w.join();
        }
        let _ = fs::remove_dir_all(&a);
        let _ = fs::remove_dir_all(&b);
    }

    #[test]
    fn serve_does_not_publish_discovery_when_engine_init_fails() {
        let dir = test_dir("discovery-engine-fail");
        let state_path = dir.join("state.json");
        let config_path = dir.join("config.json");
        let c = Config {
            roots: vec![Root {
                id: "r".into(),
                path: dir.clone(),
            }],
            python: dir.join("unused-python.exe"),
            runtime: dir.clone(),
            lineup: dir.join("unused-lineup.cmd"),
            _legacy_timeout: None,
            metrics: dir.join("unavailable-metrics.exe"),
            exclude_paths: vec![],
            retained_text_bytes: MIB,
            process_memory_bytes: 512 * MIB,
        };
        let err = serve_with_engine(c.clone(), config_path.clone(), state_path.clone(), |_| {
            Err("simulated engine init failure".into())
        })
        .unwrap_err();
        assert!(err.to_string().contains("simulated engine init failure"));
        assert!(!state_path.exists());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);

        fs::write(&state_path, b"prior-state").unwrap();
        let err = serve_with_engine(c, config_path, state_path.clone(), |_| {
            Err("simulated engine init failure".into())
        })
        .unwrap_err();
        assert!(err.to_string().contains("simulated engine init failure"));
        assert_eq!(fs::read(&state_path).unwrap(), b"prior-state");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn serve_initializes_engine_before_publishing_discovery() {
        let dir = test_dir("discovery-after-engine");
        let state_path = dir.join("state.json");
        let config_path = dir.join("config.json");
        let c = Config {
            roots: vec![Root {
                id: "r".into(),
                path: dir.clone(),
            }],
            python: dir.join("unused-python.exe"),
            runtime: dir.clone(),
            lineup: dir.join("unused-lineup.cmd"),
            _legacy_timeout: None,
            metrics: dir.join("unavailable-metrics.exe"),
            exclude_paths: vec![],
            retained_text_bytes: MIB,
            process_memory_bytes: 512 * MIB,
        };
        let engine_ran_before_discovery = Arc::new(AtomicBool::new(false));
        let flag = engine_ran_before_discovery.clone();
        let server_state = state_path.clone();
        let server = std::thread::spawn(move || {
            serve_with_engine(c, config_path, server_state.clone(), move |cap| {
                assert!(
                    !server_state.exists(),
                    "discovery file must not exist before Engine::new runs"
                );
                flag.store(true, Ordering::SeqCst);
                Engine::new(cap)
            })
        });
        loop {
            if client(&state_path, "status", Value::Null).is_ok() {
                break;
            }
            if server.is_finished() {
                panic!("daemon startup failed: {:?}", server.join().unwrap());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(engine_ran_before_discovery.load(Ordering::SeqCst));
        assert!(state_path.exists());
        let stopped = client(&state_path, "stop", Value::Null);
        let ended = server.join().unwrap();
        assert!(stopped.is_ok());
        assert!(ended.is_ok());
        let _ = fs::remove_dir_all(&dir);
    }
}
