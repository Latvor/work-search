use crate::{
    child_io::{command, gate, output_bounded, ClassifiedError},
    file_identity,
    model::*,
    path_spelling::cli_path,
    policy::*,
};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub fn parse_ledger(text: &str, ledger: &str, root: &str, revision: &str) -> Result<Vec<Record>> {
    fn header(line: &str) -> Option<(String, u64)> {
        if !line.starts_with("- ") {
            return None;
        }
        let pos = line.find("position ")?;
        let seq = line[pos + 9..]
            .split(|c: char| !c.is_ascii_digit())
            .next()?
            .parse()
            .ok()?;
        let e = if line.starts_with("- E-") {
            2
        } else {
            line[..pos].rfind("(E-")? + 1
        };
        let id = line[e..]
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
            .next()?;
        if id.len() < 3 {
            return None;
        }
        Some((id.into(), seq))
    }
    fn flush(
        row: Option<(String, u64, String)>,
        out: &mut Vec<Record>,
        ledger: &str,
        root: &str,
        revision: &str,
    ) {
        if let Some((id, seq, body)) = row {
            let source = body
                .lines()
                .find_map(|l| l.trim().strip_prefix("source: "))
                .unwrap_or(&id)
                .trim_matches('"')
                .to_owned();
            let mut edges = Vec::new();
            for l in body
                .lines()
                .filter(|l| l.trim().starts_with("supersedes:") || l.trim().starts_with("revises:"))
            {
                for word in l.split(|c: char| !c.is_ascii_alphanumeric() && c != '-') {
                    if word.starts_with("E-") {
                        edges.push(word.to_owned());
                    }
                }
            }
            out.push(Record {
                source_id: format!("ledger:{}:{}", normalized(Path::new(ledger)), source),
                kind: "ledger".into(),
                root: root.into(),
                locator: Locator::Ledger {
                    ledger: ledger.into(),
                    seq,
                    entry_id: id,
                },
                revision: format!("{revision}:seq:{seq}"),
                view: "index".into(),
                text: body,
                source,
                instance: String::new(),
                supersedes: edges,
            });
        }
    }
    let mut row: Option<(String, u64, String)> = None;
    let mut out = Vec::new();
    for line in text.lines() {
        if line.starts_with("## Parent ") || line.starts_with("## Seams with siblings") {
            flush(row.take(), &mut out, ledger, root, revision);
            break;
        }
        if let Some((id, seq)) = header(line) {
            flush(row.take(), &mut out, ledger, root, revision);
            row = Some((id, seq, format!("{line}\n")));
        } else if line.starts_with("  ") {
            if let Some((_, _, body)) = &mut row {
                body.push_str(line);
                body.push('\n');
            }
        } else if !line.is_empty() {
            flush(row.take(), &mut out, ledger, root, revision);
        }
    }
    flush(row, &mut out, ledger, root, revision);
    if out.is_empty() && !text.contains("Consumer: index") {
        return Err("unsupported ledger renderer/consumer".into());
    }
    // Latest source version replaces earlier projections, preserving original entry ID and explicit edges.
    let mut latest: HashMap<String, Record> = HashMap::new();
    for r in out {
        if !latest
            .get(&r.source_id)
            .is_some_and(|old| match (&old.locator, &r.locator) {
                (Locator::Ledger { seq: a, .. }, Locator::Ledger { seq: b, .. }) => a > b,
                _ => false,
            })
        {
            latest.insert(r.source_id.clone(), r);
        }
    }
    let superseded: HashSet<String> = latest.values().flat_map(|r| r.supersedes.clone()).collect();
    Ok(latest
        .into_values()
        .filter(|r| match &r.locator {
            Locator::Ledger { entry_id, .. } => !superseded.contains(entry_id),
            _ => true,
        })
        .collect())
}

struct Collector<'a, W: Write> {
    c: &'a Config,
    root: &'a Root,
    stopped: &'a dyn Fn() -> bool,
    out: &'a mut W,
    budget: u64,
    bytes: u64,
    complete: bool,
    paths: HashSet<String>,
    identities: HashMap<String, (String, String)>,
    entries: usize,
    instances: HashSet<String>,
}
fn ledger_revision(ledger: &Path) -> Result<String> {
    let mut revision_text = revision(&fs::metadata(ledger)?);
    for extension in ["journal.jsonl", "index.json"] {
        let p = ledger.with_extension(extension);
        revision_text.push_str(&format!(
            ":{}",
            fs::metadata(p).map(|m| revision(&m)).unwrap_or_default()
        ));
    }
    Ok(revision_text)
}
// Metadata comes from the archived renderer edition used for the filtered view.
#[derive(serde::Deserialize)]
struct RuntimeInstance {
    decide: Option<String>,
    instance: PathBuf,
    ledger: PathBuf,
    parent_instance: Option<PathBuf>,
}
const PIN_CHECK: &str = "import sys,hashlib; from pathlib import Path; expected={'ledger.py': '79a2e9e2319fafe876c711ea8a5cd054f8eff22950e3ddefb188d05a36cfa900', 'goalview.py': '25b0cf78e62011dc4bdb057a697bf07c2be93d9e9d32e4660e76feb2a4cbf380', 'handup.py': 'ac3ab377aa7f887c7abff563d5cc2872fc0feb460d5bbce4355a711a3be08a21'}; base=Path.cwd()/'cognition'; assert all(hashlib.sha256((base/n).read_bytes()).hexdigest()==h for n,h in expected.items()), 'runtime pin content changed'; ";
// Connector calls run outside any cognition session: the session variables that select
// a runtime step, instance or phase are removed, so an ambient session in the daemon's
// environment cannot steer instance admission or the ledger view.
const RUNTIME_SESSION_VARS: [&str; 3] = ["COGNITION_STEP", "COGNITION_INSTANCE", "COGNITION_PHASE"];
fn runtime_command(python: &Path, runtime: &Path) -> std::process::Command {
    let mut cmd = command(python);
    cmd.current_dir(runtime).env("PYTHONPATH", runtime);
    for name in RUNTIME_SESSION_VARS {
        cmd.env_remove(name);
    }
    cmd
}
fn runtime_instance(
    path: &Path,
    c: &Config,
    admission: bool,
    stopped: &dyn Fn() -> bool,
) -> Result<RuntimeInstance> {
    let runtime = fs::canonicalize(&c.runtime)?;
    let path = canonical_allowed(path, &c.roots)?;
    // All source locations come from the runtime's own instance()/located(),
    // not a second Rust interpretation of its raw configuration.
    let script = format!("{PIN_CHECK}import json; from cognition.ledger import instance,located; from cognition.goalview import decide_step; v=instance(sys.argv[1]); p=v.get('parent_instance'); print(json.dumps(dict(decide=decide_step(v) if sys.argv[2]=='admission' else None,instance=v['instance_path'],ledger=v['ledger'],parent_instance=located(p,Path(v['root'])).as_posix() if p else None)))");
    let mut cmd = runtime_command(&c.python, &runtime);
    cmd.args(["-P", "-c", &script])
        .arg(path)
        .arg(if admission { "admission" } else { "metadata" });
    let output = output_bounded(&mut cmd, 16 * 1024, Duration::from_secs(60), stopped)
        .map_err(|e| format!("runtime instance/admission failed; ledger view not invoked: {e}"))?;
    Ok(serde_json::from_slice(&output)?)
}
fn require_decide(path: &Path, c: &Config, stopped: &dyn Fn() -> bool) -> Result<RuntimeInstance> {
    let metadata = runtime_instance(path, c, true, stopped)?;
    metadata
        .decide
        .as_deref()
        .filter(|s| !s.is_empty() && *s != "index")
        .ok_or("runtime has no Decide distinct from index; unfiltered view rejected")?;
    Ok(metadata)
}
// The runtime reads the instance, its ledger, the ledger's journal/index companions
// and its pending spool directory natively, so none of them may sit under a built-in
// or configured exclusion.
fn ledger_sources_excluded(instances: &[&Path], ledger: &Path, c: &Config) -> bool {
    let mut spool = ledger.as_os_str().to_owned();
    spool.push(".spool");
    instances
        .iter()
        .map(|p| p.to_path_buf())
        .chain([
            ledger.to_path_buf(),
            ledger.with_extension("journal.jsonl"),
            ledger.with_extension("index.json"),
            PathBuf::from(spool),
        ])
        .any(|p| configured_exclusion(&p, c))
}
fn validate_parent(
    path: &Path,
    c: &Config,
    budget: &mut u64,
    bytes: &mut u64,
    stopped: &dyn Fn() -> bool,
) -> Result<()> {
    stable_read(path, c, budget, bytes)?;
    let metadata = runtime_instance(path, c, false, stopped)?;
    let ledger = canonical_allowed(&metadata.ledger, &c.roots)?;
    if ledger_sources_excluded(&[path, &metadata.instance], &ledger, c) {
        return Err("parent ledger under explicit exclusion".into());
    }
    // view reads the direct parent only; no unrelated grandparent traversal.
    Ok(())
}
fn encode_event_for_wire(e: Event) -> Result<(Vec<u8>, bool)> {
    let encoded = serde_json::to_vec(&e)?;
    if encoded.len() + 1 <= MAX_WIRE {
        return Ok((encoded, false));
    }
    if let Event::Upsert { record } = e {
        let path = match &record.locator {
            Locator::Document { path, .. } => path.clone(),
            Locator::Ledger { ledger, .. } => ledger.clone(),
            Locator::Session { session_id, .. } => session_id.clone(),
        };
        let gap = serde_json::to_vec(&Event::Gap {
            path,
            reason: "encoded wire frame cap exceeded".into(),
        })?;
        return Ok((gap, true));
    }
    Err("wire frame exceeded".into())
}
impl<W: Write> Collector<'_, W> {
    fn emit(&mut self, e: Event) -> Result<()> {
        let (encoded, downgraded) = encode_event_for_wire(e)?;
        if downgraded {
            self.complete = false;
        }
        if encoded.len() + 1 > MAX_WIRE {
            return Err("wire frame exceeds producer cap".into());
        }
        self.out.write_all(&encoded)?;
        self.out.write_all(b"\n")?;
        Ok(())
    }
    fn gap(&mut self, p: &Path, reason: &str) -> Result<()> {
        self.complete = false;
        self.emit(Event::Gap {
            path: cli_path(&p),
            reason: reason.into(),
        })
    }
    fn walk(&mut self, path: &Path, depth: usize) -> Result<()> {
        if (self.stopped)() {
            return Err("collector stopped".into());
        }
        if self.budget == 0 {
            return self.gap(path, "batch byte budget deferred; retry required");
        }
        if depth > 128 || self.entries >= 2_000_000 {
            return self.gap(path, "walk depth/count cap");
        }
        self.entries += 1;
        if secret(path) {
            if let Ok(m) = fs::symlink_metadata(path) {
                self.emit(Event::Metadata {
                    path: cli_path(path),
                    size: m.len(),
                    modified: revision(&m),
                })?;
            }
            return Ok(());
        }
        if excluded(path) || self.c.exclude_paths.iter().any(|e| within(path, e)) {
            return Ok(());
        }
        let p = match fs::canonicalize(path) {
            Ok(p) => p,
            Err(_) => return self.gap(path, "missing/unresolvable"),
        };
        if secret(&p) {
            if let Ok(m) = fs::symlink_metadata(path) {
                self.emit(Event::Metadata {
                    path: cli_path(path),
                    size: m.len(),
                    modified: revision(&m),
                })?;
            }
            return Ok(());
        }
        if excluded(&p) || self.c.exclude_paths.iter().any(|e| within(&p, e)) {
            return Ok(());
        }
        if !within(&p, &self.root.path) {
            return self.gap(path, "junction/symlink outside root");
        }
        if !self.paths.insert(normalized(&p)) {
            return Ok(());
        }
        if p.is_dir() {
            let entries = match fs::read_dir(&p) {
                Ok(e) => e,
                Err(_) => return self.gap(&p, "directory unavailable"),
            };
            for item in entries {
                match item {
                    Ok(e) => self.walk(&e.path(), depth + 1)?,
                    Err(_) => self.gap(&p, "directory entry unavailable")?,
                };
                if self.budget == 0 {
                    self.gap(&p, "batch byte budget deferred; retry required")?;
                    break;
                }
                if self.entries >= 2_000_000 {
                    self.gap(&p, "batch count bound reached")?;
                    break;
                }
            }
        } else if p.file_name().is_some_and(|v| v == "instance.json") {
            self.ledger(&p)?;
        } else if eligible(&p) {
            let id = format!("document:{}", normalized(&p));
            let file = match fs::File::open(&p) {
                Ok(f) => f,
                Err(_) => return self.gap(&p, "document unavailable"),
            };
            let pre_identity = match file_identity::identity(&file) {
                Ok(id) => id,
                Err(_) => return self.gap(&p, "document identity unavailable"),
            };
            drop(file);
            if let Some((existing, alias)) = self.identities.get(&pre_identity).cloned() {
                self.emit(Event::Seen {
                    source_id: existing,
                })?;
                self.emit(Event::Delete {
                    source_id: id,
                    view: "index".into(),
                })?;
                self.emit(Event::Gap {
                    path: cli_path(&p),
                    reason: format!("hardlink alias of {alias}; content deduplicated"),
                })?;
                return Ok(());
            }
            match stable_read_with_identity(&p, self.c, &mut self.budget, &mut self.bytes) {
                Ok((text, revision, admitted_identity)) => {
                    if let Some((existing, alias)) = self.identities.get(&admitted_identity).cloned()
                    {
                        self.emit(Event::Seen {
                            source_id: existing,
                        })?;
                        self.emit(Event::Delete {
                            source_id: id,
                            view: "index".into(),
                        })?;
                        self.emit(Event::Gap {
                            path: cli_path(&p),
                            reason: format!("hardlink alias of {alias}; content deduplicated"),
                        })?;
                        return Ok(());
                    }
                    self.identities
                        .insert(admitted_identity, (id.clone(), cli_path(&p)));
                    self.emit(Event::Seen {
                        source_id: id.clone(),
                    })?;
                    let aliases = if p != path && !secret(path) && !excluded(path) {
                        vec![cli_path(path)]
                    } else {
                        vec![]
                    };
                    self.emit(Event::Upsert {
                        record: Record {
                            source_id: id,
                            kind: "document".into(),
                            root: self.root.id.clone(),
                            locator: Locator::Document {
                                path: cli_path(&p),
                                line: 1,
                                aliases,
                            },
                            revision,
                            view: "index".into(),
                            text,
                            source: String::new(),
                            instance: String::new(),
                            supersedes: vec![],
                        },
                    })?;
                }
                Err(e) => self.gap(&p, &e.to_string())?,
            }
        }
        Ok(())
    }
    fn ledger(&mut self, instance: &Path) -> Result<()> {
        if !self.instances.insert(normalized(instance)) {
            return Ok(());
        }
        // A refused admission and a later successful view name the instance alike, so the
        // success can retire the refusal's metadata-only entry.
        let observed = cli_path(instance);
        // Withdraw the previous projection even when metadata/admission/view fails.
        // Kept stale document revisions must never preserve a now-unfiltered ledger.
        self.emit(Event::LedgerInvalidated {
            instance: observed.clone(),
        })?;
        let (_text, instance_rev) =
            match stable_read(instance, self.c, &mut self.budget, &mut self.bytes) {
                Ok(r) => r,
                Err(e) => return self.gap(instance, &e.to_string()),
            };
        let metadata = match require_decide(instance, self.c, self.stopped) {
            Ok(v) => v,
            Err(e) => {
                if let Ok(m) = fs::metadata(instance) {
                    self.emit(Event::Metadata {
                        path: observed,
                        size: m.len(),
                        modified: instance_rev,
                    })?;
                }
                return self.gap(instance, &format!("ledger not read: {e}"));
            }
        };
        let ledger = match canonical_allowed(&metadata.ledger, &self.c.roots) {
            Ok(p) => p,
            Err(_) => return self.gap(instance, "runtime-resolved ledger outside policy"),
        };
        if ledger_sources_excluded(&[instance, &metadata.instance], &ledger, self.c) {
            return self.gap(
                instance,
                "runtime-resolved ledger, journal or index under explicit exclusion",
            );
        }
        if let Some(parent) = metadata.parent_instance {
            if let Err(e) = validate_parent(
                &parent,
                self.c,
                &mut self.budget,
                &mut self.bytes,
                self.stopped,
            ) {
                return self.gap(instance, &format!("parent instance metadata boundary: {e}"));
            }
        }
        let instance = &metadata.instance;
        let before = match ledger_revision(&ledger) {
            Ok(r) => r,
            Err(e) => {
                return self.gap(
                    instance,
                    &format!("ledger revision unavailable before view: {e}"),
                );
            }
        };
        let mut cmd = runtime_command(&self.c.python, &self.c.runtime);
        cmd.args(["-P", "-c", &format!("{PIN_CHECK}import runpy; sys.argv=['cognition.ledger']+sys.argv[1:]; runpy.run_module('cognition.ledger',run_name='__main__')"), "view", "--instance"])
            .arg(instance)
            .args(["--consumer", "index", "--since-seq", "0"]);
        if self.budget < MAX_FILE {
            return self.gap(instance, "ledger view byte budget deferred; retry required");
        }
        let view_cap = MAX_FILE;
        // Reserve the maximum pipe read even on failed/oversized views. The extra sentinel fits in the reservation.
        if view_cap < 2 {
            return self.gap(instance, "ledger view byte budget exhausted");
        }
        self.budget -= view_cap;
        self.bytes += view_cap;
        let output = match output_bounded(
            &mut cmd,
            view_cap - 1,
            Duration::from_secs(120),
            self.stopped,
        ) {
            Ok(b) => b,
            Err(e) => return self.gap(instance, &format!("ledger view failed: {e}")),
        };
        // Successful calls release the unused reservation; failures stay conservatively charged.
        self.bytes -= view_cap - output.len() as u64;
        self.budget += view_cap - output.len() as u64;
        let after_ledger = match ledger_revision(&ledger) {
            Ok(r) => r,
            Err(_) => return self.gap(instance, "ledger/instance rewritten during view; retry"),
        };
        let after_instance = match fs::metadata(instance) {
            Ok(m) => revision(&m),
            Err(_) => return self.gap(instance, "ledger/instance rewritten during view; retry"),
        };
        if before != after_ledger || instance_rev != after_instance {
            return self.gap(instance, "ledger/instance rewritten during view; retry");
        }
        let text = match String::from_utf8(output) {
            Ok(t) => t,
            Err(_) => return self.gap(instance, "ledger view invalid UTF-8"),
        };
        let records = match parse_ledger(&text, &cli_path(&ledger), &self.root.id, &before) {
            Ok(r) => r,
            Err(_) => return self.gap(instance, "ledger view header parse failure"),
        };
        self.emit(Event::LedgerVisible {
            ledger: cli_path(&ledger),
            source_ids: records.iter().map(|r| r.source_id.clone()).collect(),
            instance: observed,
        })?;
        for mut record in records {
            record.instance = cli_path(instance);
            self.emit(Event::Seen {
                source_id: record.source_id.clone(),
            })?;
            self.emit(Event::Upsert { record })?;
        }
        Ok(())
    }
}
fn collect_to_writer<W: Write>(
    c: &Config,
    root_id: &str,
    full: bool,
    paths: &[PathBuf],
    byte_cap: u64,
    stopped: &dyn Fn() -> bool,
    out: &mut W,
) -> Result<u64> {
    let root = c
        .roots
        .iter()
        .find(|r| r.id == root_id)
        .ok_or("unknown root")?;
    let scoped_config = Config {
        roots: vec![root.clone()],
        ..c.clone()
    };
    let mut cx = Collector {
        c: &scoped_config,
        root,
        stopped,
        out,
        budget: byte_cap.min(if full { FULL_CAP } else { SCOPED_CAP }),
        bytes: 0,
        complete: true,
        paths: HashSet::new(),
        identities: HashMap::new(),
        entries: 0,
        instances: HashSet::new(),
    };
    if paths.is_empty() {
        cx.walk(&root.path, 0)?;
    } else {
        for p in paths {
            if stopped() {
                return Err("collector stopped".into());
            }
            // Notifications are lexical root-relative paths; reject escapes even for deletions.
            if !within(p, &root.path) || excluded(p) {
                continue;
            }
            // Only a confirmed absence removes indexed content; an entry whose metadata
            // cannot be read is a coverage gap, never a deletion.
            let missing = match fs::metadata(p) {
                Ok(_) => false,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                Err(e) => {
                    cx.gap(p, &format!("path unavailable; deletion not verified: {e}"))?;
                    continue;
                }
            };
            if missing {
                if p.file_name().is_some_and(|n| n == "instance.json") {
                    cx.emit(Event::LedgerInvalidated {
                        instance: cli_path(p),
                    })?;
                }
                cx.emit(Event::DeletePath { path: cli_path(&p) })?;
                cx.emit(Event::Delete {
                    source_id: format!("document:{}", normalized(p)),
                    view: "index".into(),
                })?;
            } else {
                cx.walk(p, 0)?;
            }
            // Ordinary document changes never rerender unrelated ledger accounts.
            if secret(p) {
                continue;
            }
            let ledger_change = p.file_name().is_some_and(|n| {
                let n = n.to_string_lossy();
                n == "instance.json"
                    || n == "ledger.json"
                    || n.ends_with(".journal.jsonl")
                    || n.ends_with(".index.json")
            });
            if !ledger_change {
                continue;
            }
            let mut ancestor = p.parent();
            while let Some(a) = ancestor {
                if !within(a, &root.path) {
                    break;
                }
                let instance = a.join("instance.json");
                if instance.exists() {
                    cx.ledger(&instance)?;
                    break;
                }
                ancestor = a.parent();
            }
        }
    }
    cx.emit(Event::Done {
        root: root.id.clone(),
        bytes_read: cx.bytes,
        complete: cx.complete,
    })?;
    Ok(cx.bytes)
}

pub fn collect(
    c: &Config,
    root_id: &str,
    full: bool,
    paths: &[PathBuf],
    byte_cap: u64,
    stopped: &dyn Fn() -> bool,
) -> Result<u64> {
    // Recheck after lineup grants the slot: load may have changed while queued.
    gate(c, root_id, stopped)?;
    let mut stdout = std::io::stdout().lock();
    collect_to_writer(c, root_id, full, paths, byte_cap, stopped, &mut stdout)
}
// One resumable metadata page; no document/ledger contents are read here.
// Directory offsets are valid only while the directory revision is stable.
pub fn inventory_page(c: &Config, root_id: &str, cursor: InventoryCursor) -> Result<Vec<Event>> {
    let root = c
        .roots
        .iter()
        .find(|r| r.id == root_id)
        .ok_or("unknown root")?;
    let mut events = Vec::new();
    let mut files = Vec::new();
    let mut directories = Vec::new();
    let mut complete = true;
    let classify = |p: PathBuf,
                    files: &mut Vec<(PathBuf, u64)>,
                    dirs: &mut Vec<InventoryCursor>,
                    events: &mut Vec<Event>,
                    complete: &mut bool|
     -> Result<()> {
        if !within(&p, &root.path) || !crate::policy::watch_path(&p, c) {
            return Ok(());
        }
        if p.to_str().is_none() {
            *complete = false;
            if let Ok(m) = fs::symlink_metadata(&p) {
                events.push(Event::Metadata {
                    path: cli_path(&p),
                    size: m.len(),
                    modified: revision(&m),
                });
            }
            events.push(Event::Gap {
                path: cli_path(&p),
                reason: "non-unicode path name".into(),
            });
            return Ok(());
        }
        // Only a confirmed absence is a deletion. Any other metadata failure is a visible
        // gap that keeps prior metadata and indexed content until a later refresh.
        let unverified = |p: &Path, e: std::io::Error, events: &mut Vec<Event>, complete: &mut bool| {
            *complete = false;
            events.push(Event::Gap {
                path: cli_path(p),
                reason: format!("inventory metadata unavailable; deletion not verified: {e}"),
            });
        };
        if secret(&p) {
            match fs::symlink_metadata(&p) {
                Ok(m) => events.push(Event::Metadata {
                    path: cli_path(&p),
                    size: m.len(),
                    modified: revision(&m),
                }),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    events.push(Event::DeletePath { path: cli_path(&p) })
                }
                Err(e) => unverified(&p, e, events, complete),
            }
            return Ok(());
        }
        match fs::metadata(&p) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                files.push((p, 0));
                return Ok(());
            }
            Err(e) => {
                unverified(&p, e, events, complete);
                return Ok(());
            }
        }
        let resolved = match canonical_allowed(&p, &c.roots) {
            Ok(r) => r,
            Err(e) => {
                *complete = false;
                events.push(Event::Gap {
                    path: cli_path(&p),
                    reason: format!("junction/symlink outside root or unresolvable: {e}"),
                });
                return Ok(());
            }
        };
        if !within(&resolved, &root.path) || !crate::policy::watch_path(&resolved, c) {
            *complete = false;
            events.push(Event::Gap {
                path: cli_path(&p),
                reason: "junction/symlink outside root".into(),
            });
            return Ok(());
        }
        if resolved.to_str().is_none() {
            *complete = false;
            if let Ok(m) = fs::symlink_metadata(&p) {
                events.push(Event::Metadata {
                    path: cli_path(&p),
                    size: m.len(),
                    modified: revision(&m),
                });
            }
            events.push(Event::Gap {
                path: cli_path(&p),
                reason: "non-unicode path name".into(),
            });
            return Ok(());
        }
        let m = match fs::metadata(&resolved) {
            Ok(m) => m,
            Err(e) => {
                *complete = false;
                events.push(Event::Gap {
                    path: cli_path(&p),
                    reason: format!("inventory metadata unavailable: {e}"),
                });
                return Ok(());
            }
        };
        if m.is_dir() {
            dirs.push(InventoryCursor {
                path: resolved,
                offset: 0,
                revision: None,
            });
        } else {
            files.push((
                resolved.clone(),
                if resolved.file_name().is_some_and(|n| {
                    n == "instance.json"
                        || n == "ledger.json"
                        || n.to_string_lossy().ends_with(".journal.jsonl")
                        || n.to_string_lossy().ends_with(".index.json")
                }) {
                    2 * MAX_FILE
                } else {
                    m.len().min(MAX_FILE)
                },
            ));
        }
        Ok(())
    };
    if !within(&cursor.path, &root.path) || !crate::policy::watch_path(&cursor.path, c) {
        return Err("inventory scope outside root".into());
    }
    if secret(&cursor.path) || !cursor.path.is_dir() {
        classify(
            cursor.path,
            &mut files,
            &mut directories,
            &mut events,
            &mut complete,
        )?;
    } else {
        let p = match canonical_allowed(&cursor.path, &c.roots) {
            Ok(p) if within(&p, &root.path) && crate::policy::watch_path(&p, c) => Some(p),
            Ok(_) => {
                complete = false;
                events.push(Event::Gap {
                    path: cli_path(&cursor.path),
                    reason: "junction/symlink outside root".into(),
                });
                None
            }
            Err(e) => {
                complete = false;
                events.push(Event::Gap {
                    path: cli_path(&cursor.path),
                    reason: format!("junction/symlink outside root or unresolvable: {e}"),
                });
                None
            }
        };
        if let Some(p) = p {
            let rev = revision(&fs::metadata(&p)?);
            if cursor.revision.as_ref().is_some_and(|old| *old != rev) {
                return Err(ClassifiedError::transient(
                    "inventory directory changed between pages; reconcile again",
                ));
            }
            let started = Instant::now();
            // read_dir order is unspecified: sort names so stable revision + offset
            // cannot silently omit a name across separate child processes.
            let mut names = Vec::new();
            let mut name_bytes = 0usize;
            for item in fs::read_dir(&p)? {
                let name = item?.path();
                name_bytes += name.as_os_str().len() * 2;
                names.push(name);
                if names.len() > 2_000_000
                    || name_bytes > 128 * MIB as usize
                    || started.elapsed() > Duration::from_secs(60)
                {
                    return Err("inventory directory metadata/time bound".into());
                }
            }
            names.sort();
            if cursor.offset > names.len() {
                return Err("inventory offset invalid".into());
            }
            let remaining = names.len() - cursor.offset;
            let mut count = 0;
            for path in names.into_iter().skip(cursor.offset).take(512) {
                if path.is_dir()
                    || eligible(&path)
                    || secret(&path)
                    || path.file_name().is_some_and(|n| n == "instance.json")
                {
                    classify(
                        path,
                        &mut files,
                        &mut directories,
                        &mut events,
                        &mut complete,
                    )?;
                }
                count += 1;
            }
            if revision(&fs::metadata(&p)?) != rev {
                return Err(ClassifiedError::transient(
                    "inventory directory changed during page",
                ));
            }
            if remaining > count {
                directories.push(InventoryCursor {
                    path: p,
                    offset: cursor.offset + count,
                    revision: Some(rev),
                });
            }
        }
    }
    events.push(Event::Inventory { files, directories });
    events.push(Event::Done {
        root: root_id.into(),
        bytes_read: 0,
        complete,
    });
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{child_io::metric_mean, wire, wire::read_json_line};
    #[test]
    fn runtime_admission_uses_instance_and_decide_step_before_any_view() {
        use serde_json::json;
        let root = test_dir("runtime-admission");
        let c = Config {
            roots: vec![Root {
                id: "r".into(),
                path: root.clone(),
            }],
            python: PathBuf::from(
                std::env::var_os("WORK_SEARCH_TEST_PYTHON")
                    .expect("configure the test python executable or runtime pin"),
            ),
            runtime: PathBuf::from(
                std::env::var_os("WORK_SEARCH_TEST_RUNTIME")
                    .expect("configure the test runtime executable or runtime pin"),
            ),
            lineup: root.clone(),
            _legacy_timeout: None,
            metrics: root.clone(),
            exclude_paths: vec![],
            retained_text_bytes: MIB,
            process_memory_bytes: 512 * MIB,
        };
        // No ledger file exists: admission may load only instance metadata.
        let fixtures = [
            (json!({"steps":[]}), None),
            (json!({"goal_view":false,"steps":[{"id":"decide"}]}), None),
            (
                json!({"goal_view":{"decide":"missing"},"steps":[{"id":"decide"}]}),
                None,
            ),
            (
                json!({"goal_view":{"decide":"index"},"steps":[{"id":"index"}]}),
                None,
            ),
            (
                json!({"goal_view":{"decide":"select"},"steps":[{"id":"select"}]}),
                Some("select"),
            ),
            (
                json!({"cohorts":{"decide":"choose"},"steps":[{"id":"choose"}]}),
                Some("choose"),
            ),
            (json!({"steps":[{"id":"decide"}]}), Some("decide")),
            (json!({"steps":[{"id":"d","role":"decider"}]}), Some("d")),
            (json!({"steps":[{"id":"d","class":"decide"}]}), Some("d")),
        ];
        for (i, (mut v, expected)) in fixtures.into_iter().enumerate() {
            v["ledger"] = json!("absent-ledger.json");
            v["runs"] = json!("runs");
            let instance = root.join(format!("instance-{i}.json"));
            fs::write(&instance, serde_json::to_vec(&v).unwrap()).unwrap();
            let admission = require_decide(&instance, &c, &|| false);
            if let Some(id) = expected {
                assert_eq!(admission.unwrap().decide.as_deref(), Some(id));
            } else {
                assert!(admission.is_err());
                let before = crate::child_io::COMMANDS.with(|n| n.get());
                let mut sink = std::io::sink();
                let mut cx = Collector {
                    c: &c,
                    root: &c.roots[0],
                    stopped: &|| false,
                    out: &mut sink,
                    budget: SCOPED_CAP,
                    bytes: 0,
                    complete: true,
                    paths: HashSet::new(),
                    identities: HashMap::new(),
                    entries: 0,
                    instances: HashSet::new(),
                };
                cx.ledger(&instance).unwrap();
                assert!(!cx.complete);
                assert_eq!(
                    crate::child_io::COMMANDS.with(|n| n.get()),
                    before + 1,
                    "only runtime admission; never construct a ledger view command"
                );
            }
        }
    }
    #[test]
    fn inventory_pages_only_metadata_and_resumes_after_512_entries() {
        let root = test_dir("inventory");
        for i in 0..600 {
            fs::write(root.join(format!("f{i}.md")), "never read this body").unwrap();
        }
        let c = Config {
            roots: vec![Root {
                id: "r".into(),
                path: root.clone(),
            }],
            python: root.clone(),
            runtime: root.clone(),
            lineup: root.clone(),
            _legacy_timeout: None,
            metrics: root.clone(),
            exclude_paths: vec![],
            retained_text_bytes: MIB,
            process_memory_bytes: 512 * MIB,
        };
        let deleted = inventory_page(
            &c,
            "r",
            InventoryCursor {
                path: root.join("deleted-secret.md"),
                offset: 0,
                revision: None,
            },
        )
        .unwrap();
        assert!(deleted
            .iter()
            .any(|e| matches!(e, Event::DeletePath { .. })));
        let events = inventory_page(
            &c,
            "r",
            InventoryCursor {
                path: root.clone(),
                offset: 0,
                revision: None,
            },
        )
        .unwrap();
        let (files, dirs) = events
            .iter()
            .find_map(|e| {
                if let Event::Inventory { files, directories } = e {
                    Some((files, directories))
                } else {
                    None
                }
            })
            .unwrap();
        assert_eq!(files.len(), 512);
        assert_eq!(dirs.len(), 1);
        assert!(events.iter().all(|e| !matches!(e, Event::Upsert { .. })));
        let next = inventory_page(&c, "r", dirs[0].clone()).unwrap();
        let more = next
            .iter()
            .find_map(|e| {
                if let Event::Inventory { files, .. } = e {
                    Some(files)
                } else {
                    None
                }
            })
            .unwrap();
        assert_eq!(more.len(), 88);
        let unique: HashSet<_> = files.iter().chain(more).map(|(p, _)| p).collect();
        assert_eq!(unique.len(), 600);
        assert!(inventory_page(
            &c,
            "r",
            InventoryCursor {
                path: root,
                offset: 512,
                revision: Some("changed".into())
            }
        )
        .is_err());
    }
    #[test]
    fn collector_argv_uses_normal_paths() {
        let drive = format!("{}:", 'X');
        let source = format!(r"\\?\{drive}\fixture\work-search.exe");
        assert_eq!(
            cli_path(Path::new(&source)),
            format!("{drive}/fixture/work-search.exe")
        );
        assert_eq!(
            cli_path(Path::new(concat!(r"\\?", r"\UNC\server\share\x"))),
            "//server/share/x"
        );
    }
    #[test]
    fn ledger_units_drop_parent_sections_keep_latest_source_and_edges() {
        let input="Consumer: index\n## parent unrelated\nparent secret words\n- E-old (position 1, state)\n  source: stable\n  text: old words\n- E-new (position 2, state)\n  source: stable\n  revises: E-old\n  text: new words\n## unrelated\nparent unrelated words\n- C-X [current] (E-cover, position 3; basis 1): current conclusion\n  supersedes: E-other; use_change: x\n## Seams with siblings\n- seam (LANE-87 <-> child; position 99; 1 revision(s))\n  contract: parent seam must not become child ledger row\n";
        let rows = parse_ledger(input, concat!("D", ":/docs/ledger.json"), "r", "rev").unwrap();
        assert_eq!(rows.len(), 2);
        let r = rows.iter().find(|r| r.source == "stable").unwrap();
        assert!(r.text.contains("new words"));
        assert!(!r.text.contains("parent"));
        assert_eq!(r.supersedes, vec!["E-old"]);
        assert!(matches!(&r.locator, Locator::Ledger { seq: 2, .. }));
    }
    #[test]
    fn gate_fails_closed_on_stale_and_short_samples() {
        let b=br#"[{"series":"host.disk.D.queue","points":[[700,1],[760,2],[820,1],[880,0],[940,1]]}]"#;
        assert_eq!(metric_mean(b, "host.disk.D.queue", 950).unwrap(), 1.);
        assert!(metric_mean(b, "host.disk.D.queue", 1200).is_err());
        assert!(metric_mean(b, "host.disk.D.busy_pct", 950).is_err());
    }
    #[test]
    fn protocol_frame_is_bounded() {
        assert!(read_json_line(&mut std::io::Cursor::new(b"12345\n"), 4).is_err());
        assert!(read_json_line(&mut std::io::Cursor::new(b"bad"), 4).is_err());
    }
    #[cfg(windows)]
    #[test]
    fn inventory_page_emits_gap_for_escaping_junction_and_keeps_siblings() {
        use std::os::windows::process::CommandExt;
        let root = test_dir("inv-junction-root");
        let outside = test_dir("inv-junction-outside");
        fs::write(root.join("good.md"), "hello").unwrap();
        let junction = root.join("ext");
        let status = std::process::Command::new("cmd")
            .creation_flags(0x0800_0000)
            .args([
                "/c",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");
        let c = Config {
            roots: vec![Root {
                id: "r".into(),
                path: root.clone(),
            }],
            python: root.clone(),
            runtime: root.clone(),
            lineup: root.clone(),
            _legacy_timeout: None,
            metrics: root.clone(),
            exclude_paths: vec![],
            retained_text_bytes: MIB,
            process_memory_bytes: 512 * MIB,
        };
        let events = inventory_page(
            &c,
            "r",
            InventoryCursor {
                path: root.clone(),
                offset: 0,
                revision: None,
            },
        )
        .expect("root page with escaping junction must return Ok with Gap");
        assert!(events.iter().any(|e| matches!(e, Event::Gap { .. })));
        let files = events
            .iter()
            .find_map(|e| match e {
                Event::Inventory { files, .. } => Some(files),
                _ => None,
            })
            .unwrap();
        assert!(files.iter().any(|(p, _)| p.ends_with("good.md")));
        assert!(events
            .iter()
            .any(|e| matches!(e, Event::Done { complete: false, .. })));

        // Direct scoped cursor on the junction itself also emits Gap instead of Err
        let direct = inventory_page(
            &c,
            "r",
            InventoryCursor {
                path: junction.clone(),
                offset: 0,
                revision: None,
            },
        )
        .expect("direct junction cursor must return Ok with Gap");
        assert!(direct.iter().any(|e| matches!(e, Event::Gap { .. })));
        assert!(direct
            .iter()
            .any(|e| matches!(e, Event::Done { complete: false, .. })));

        let _ = fs::remove_dir(&junction);
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }
    #[test]
    fn seen_precedes_a_document_or_a_wire_gap_with_the_same_read_charge() {
        let root = test_dir("document-wire");
        let path = root.join("large.md");
        let id = format!("document:{}", normalized(&path));
        let config = Config {
            roots: vec![Root {
                id: "r".into(),
                path: root.clone(),
            }],
            python: root.clone(),
            runtime: root.clone(),
            lineup: root.clone(),
            _legacy_timeout: None,
            metrics: root.clone(),
            exclude_paths: vec![],
            retained_text_bytes: 8 * MIB,
            process_memory_bytes: 512 * MIB,
        };

        // Both bodies fit the read budget. Only the quotes double in size on the wire.
        let bytes = 6 * MIB;
        for (unit, fits) in [("a", true), ("\"", false)] {
            let body = unit.repeat(bytes as usize);
            fs::write(&path, &body).unwrap();
            let mut out = Vec::new();
            let paths = std::slice::from_ref(&path);
            let read =
                collect_to_writer(&config, "r", false, paths, bytes, &|| false, &mut out).unwrap();
            assert_eq!(read, bytes);

            let mut input = out.as_slice();
            let mut next = || {
                let line = read_json_line(&mut input, MAX_WIRE).unwrap().unwrap();
                serde_json::from_slice::<Event>(&line).unwrap()
            };
            assert!(matches!(next(), Event::Seen { source_id } if source_id == id));
            if fits {
                assert!(matches!(next(), Event::Upsert { record }
                        if record.source_id == id && record.text == body));
            } else {
                assert!(matches!(next(), Event::Gap { path: p, reason }
                        if p == cli_path(&path) && reason == "encoded wire frame cap exceeded"));
            }
            assert!(matches!(next(), Event::Done { root, bytes_read, complete }
                    if root == "r" && bytes_read == bytes && complete == fits));
            assert!(input.is_empty());
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn escaped_document_exceeding_max_wire_emits_gap_instead_of_oversized_frame() {
        // 2 MiB of ASCII control byte 0x01 expands 6x (`\u0001`) to >12 MiB (> MAX_WIRE 10 MiB).
        let text = "\x01".repeat(2 * 1024 * 1024);
        let event = Event::Upsert {
            record: Record {
                source_id: "document:x:/big.md".into(),
                kind: "document".into(),
                root: "r".into(),
                locator: Locator::Document {
                    path: concat!("X", ":/big.md").into(),
                    line: 1,
                    aliases: vec![],
                },
                revision: "1:1".into(),
                view: "index".into(),
                text,
                source: String::new(),
                instance: String::new(),
                supersedes: vec![],
            },
        };
        let (wire_bytes, downgraded) = encode_event_for_wire(event).unwrap();
        assert!(downgraded);
        assert!(wire_bytes.len() + 1 <= MAX_WIRE);
        let decoded: Event = serde_json::from_slice(&wire_bytes).unwrap();
        assert!(matches!(
            decoded,
            Event::Gap { ref reason, .. } if reason == "encoded wire frame cap exceeded"
        ));
    }
    #[cfg(windows)]
    #[test]
    fn inventory_page_turns_non_unicode_entry_into_gap_and_keeps_siblings() {
        use std::os::windows::ffi::OsStringExt;
        let root = test_dir("inv-non-unicode");
        let good = root.join("good.md");
        fs::write(&good, "hello").unwrap();
        let bad_name = std::ffi::OsString::from_wide(&[
            b'b' as u16,
            0xD800u16,
            b'.' as u16,
            b'm' as u16,
            b'd' as u16,
        ]);
        let bad = root.join(bad_name);
        fs::write(&bad, "surrogate").unwrap();
        let c = Config {
            roots: vec![Root {
                id: "r".into(),
                path: root.clone(),
            }],
            python: root.clone(),
            runtime: root.clone(),
            lineup: root.clone(),
            _legacy_timeout: None,
            metrics: root.clone(),
            exclude_paths: vec![],
            retained_text_bytes: MIB,
            process_memory_bytes: 512 * MIB,
        };
        let events = inventory_page(
            &c,
            "r",
            InventoryCursor {
                path: root.clone(),
                offset: 0,
                revision: None,
            },
        )
        .unwrap();
        // Every emitted event must serialize cleanly through JSON without error.
        for event in &events {
            let line = serde_json::to_string(event).unwrap();
            assert!(!line.is_empty());
        }
        assert!(events.iter().any(|e| matches!(
            e,
            Event::Gap { ref reason, .. } if reason == "non-unicode path name"
        )));
        let files = events
            .iter()
            .find_map(|e| match e {
                Event::Inventory { files, .. } => Some(files),
                _ => None,
            })
            .unwrap();
        assert!(files.iter().any(|(p, _)| p.ends_with("good.md")));
        assert!(files.iter().all(|(p, _)| p.to_str().is_some()));
        let _ = fs::remove_file(&bad);
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn ledger_view_is_idempotent_after_initial_run_on_pinned_runtime() {
        use serde_json::json;
        let root = test_dir("ledger-idempotent");
        let python = PathBuf::from(
            std::env::var_os("WORK_SEARCH_TEST_PYTHON").expect("configure test python"),
        );
        let runtime = PathBuf::from(
            std::env::var_os("WORK_SEARCH_TEST_RUNTIME").expect("configure test runtime"),
        );
        let inst = root.join("instance.json");
        let ledger = root.join("ledger.json");
        fs::write(
            &inst,
            serde_json::to_vec(&json!({
                "ledger": "ledger.json",
                "runs": "runs",
                "goal_view": {"decide": "decide"},
                "steps": [{"id": "decide"}, {"id": "index"}]
            }))
            .unwrap(),
        )
        .unwrap();
        let run_view = || {
            let mut cmd = command(&python);
            cmd.current_dir(&runtime)
                .env("PYTHONPATH", &runtime)
                .args(["-P", "-m", "cognition.ledger", "view", "--instance"])
                .arg(&inst)
                .args(["--consumer", "index", "--since-seq", "0"]);
            output_bounded(&mut cmd, 64 * 1024, Duration::from_secs(30), &|| false).unwrap()
        };
        let out1 = String::from_utf8(run_view()).unwrap();
        assert!(out1.contains("Consumer: index"));
        let rev1 = revision(&fs::metadata(&ledger).unwrap());
        let out2 = String::from_utf8(run_view()).unwrap();
        assert!(out2.contains("Consumer: index"));
        let rev2 = revision(&fs::metadata(&ledger).unwrap());
        assert_eq!(rev1, rev2, "second read-only ledger view must not rewrite ledger.json");
    }

    #[test]
    fn runtime_resolved_ledger_or_journal_under_exclusion_is_refused_before_view() {
        use serde_json::json;
        let root = test_dir("ledger-exclusion");
        let private = root.join("private-ledgers");
        let excluded_journal_dir = root.join("journal-excluded");
        let a = root.join("accounts").join("a");
        for d in [&private, &excluded_journal_dir, &a] {
            fs::create_dir_all(d).unwrap();
        }
        let steps = json!([{"id": "decide"}, {"id": "index"}]);
        // (1) The instance is permitted; its runtime-resolved ledger lives under an excluded directory.
        fs::write(private.join("ledger.json"), "{}").unwrap();
        let excluded_ledger_instance = a.join("instance.json");
        fs::write(
            &excluded_ledger_instance,
            serde_json::to_vec(&json!({
                "ledger": "../../private-ledgers/ledger.json",
                "runs": "runs",
                "goal_view": {"decide": "decide"},
                "steps": steps.clone(),
            }))
            .unwrap(),
        )
        .unwrap();
        // (2) The ledger is permitted; only its journal companion is individually excluded.
        fs::write(excluded_journal_dir.join("ledger.json"), "{}").unwrap();
        let excluded_journal_instance = excluded_journal_dir.join("instance.json");
        fs::write(
            &excluded_journal_instance,
            serde_json::to_vec(&json!({
                "ledger": "ledger.json",
                "runs": "runs",
                "goal_view": {"decide": "decide"},
                "steps": steps,
            }))
            .unwrap(),
        )
        .unwrap();
        let c = Config {
            roots: vec![Root {
                id: "r".into(),
                path: root.clone(),
            }],
            python: PathBuf::from(
                std::env::var_os("WORK_SEARCH_TEST_PYTHON").expect("configure test python"),
            ),
            runtime: PathBuf::from(
                std::env::var_os("WORK_SEARCH_TEST_RUNTIME").expect("configure test runtime"),
            ),
            lineup: root.clone(),
            _legacy_timeout: None,
            metrics: root.clone(),
            exclude_paths: vec![
                private.clone(),
                excluded_journal_dir.join("ledger.journal.jsonl"),
            ],
            retained_text_bytes: MIB,
            process_memory_bytes: 512 * MIB,
        };
        for instance in [&excluded_ledger_instance, &excluded_journal_instance] {
            let before = crate::child_io::COMMANDS.with(|n| n.get());
            let mut out = Vec::new();
            let complete = {
                let mut cx = Collector {
                    c: &c,
                    root: &c.roots[0],
                    stopped: &|| false,
                    out: &mut out,
                    budget: SCOPED_CAP,
                    bytes: 0,
                    complete: true,
                    paths: HashSet::new(),
                    identities: HashMap::new(),
                    entries: 0,
                    instances: HashSet::new(),
                };
                cx.ledger(instance).unwrap();
                cx.complete
            };
            assert!(!complete, "{}", instance.display());
            let events: Vec<Event> = out
                .split(|b| *b == b'\n')
                .filter(|l| !l.is_empty())
                .map(|l| serde_json::from_slice(l).unwrap())
                .collect();
            assert!(
                events.iter().any(|e| matches!(e, Event::Gap { reason, .. } if reason.contains("explicit exclusion"))),
                "{events:?}"
            );
            assert!(events.iter().any(|e| matches!(e, Event::LedgerInvalidated { .. })));
            assert!(!events
                .iter()
                .any(|e| matches!(e, Event::Upsert { .. } | Event::LedgerVisible { .. })));
            assert_eq!(
                crate::child_io::COMMANDS.with(|n| n.get()),
                before + 1,
                "only runtime admission runs; no view command is constructed"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn runtime_calls_run_outside_any_ambient_session_in_the_pinned_runtime_directory() {
        let (python, runtime) = (Path::new(concat!("X", ":/example/python.exe")), Path::new(concat!("X", ":/example/runtime")));
        let cmd = runtime_command(python, runtime);
        let envs: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| (k.to_string_lossy().into_owned(), v.map(|v| v.to_string_lossy().into_owned())))
            .collect();
        // Both admission and the ledger view are built here, so each removal is checked
        // independently of the list the builder applies.
        for name in ["COGNITION_STEP", "COGNITION_INSTANCE", "COGNITION_PHASE"] {
            assert!(envs.contains(&(name.to_owned(), None)), "{name} must be removed: {envs:?}");
        }
        assert!(envs.contains(&("PYTHONPATH".to_owned(), Some(runtime.to_string_lossy().into_owned()))), "{envs:?}");
        assert_eq!(cmd.get_current_dir(), Some(runtime));
        assert_eq!(envs.len(), 4, "no other variable is set or removed: {envs:?}");
    }

    #[test]
    fn refused_and_recovered_instance_admissions_name_the_instance_alike_on_pinned_runtime() {
        use serde_json::json;
        let root = test_dir("ledger-recovery");
        let python = PathBuf::from(
            std::env::var_os("WORK_SEARCH_TEST_PYTHON").expect("configure test python"),
        );
        let runtime = PathBuf::from(
            std::env::var_os("WORK_SEARCH_TEST_RUNTIME").expect("configure test runtime"),
        );
        let c = Config {
            roots: vec![Root {
                id: "r".into(),
                path: root.clone(),
            }],
            python: python.clone(),
            runtime: runtime.clone(),
            lineup: root.clone(),
            _legacy_timeout: None,
            metrics: root.clone(),
            exclude_paths: vec![],
            retained_text_bytes: MIB,
            process_memory_bytes: 512 * MIB,
        };
        let inst = root.join("instance.json");
        let instance = |goal_view: serde_json::Value| {
            serde_json::to_vec(&json!({
                "ledger": "ledger.json",
                "runs": "runs",
                "goal_view": goal_view,
                "steps": [{"id": "decide"}, {"id": "index"}]
            }))
            .unwrap()
        };
        let (valid, disabled) = (instance(json!({"decide": "decide"})), instance(json!(false)));
        fs::write(&inst, &valid).unwrap();
        // The pinned runtime's own view initializes the empty ledger.
        let mut init = command(&python);
        init.current_dir(&runtime)
            .env("PYTHONPATH", &runtime)
            .args(["-P", "-m", "cognition.ledger", "view", "--instance"])
            .arg(&inst)
            .args(["--consumer", "index", "--since-seq", "0"]);
        output_bounded(&mut init, 64 * 1024, Duration::from_secs(30), &|| false).unwrap();
        let collect = |bytes: &[u8]| -> (bool, Vec<Event>) {
            fs::write(&inst, bytes).unwrap();
            let mut out = Vec::new();
            let mut cx = Collector {
                c: &c,
                root: &c.roots[0],
                stopped: &|| false,
                out: &mut out,
                budget: SCOPED_CAP,
                bytes: 0,
                complete: true,
                paths: HashSet::new(),
                identities: HashMap::new(),
                entries: 0,
                instances: HashSet::new(),
            };
            cx.ledger(&inst).unwrap();
            let complete = cx.complete;
            let events = out
                .split(|b| *b == b'\n')
                .filter(|l| !l.is_empty())
                .map(|l| serde_json::from_slice(l).unwrap())
                .collect();
            (complete, events)
        };
        let visible = |events: &[Event]| -> Vec<String> {
            events
                .iter()
                .filter_map(|e| match e {
                    Event::LedgerVisible { instance, .. } => Some(instance.clone()),
                    _ => None,
                })
                .collect()
        };
        let metadata = |events: &[Event]| -> Vec<String> {
            events
                .iter()
                .filter_map(|e| match e {
                    Event::Metadata { path, .. } => Some(path.clone()),
                    _ => None,
                })
                .collect()
        };
        let (complete, admitted) = collect(&valid);
        assert!(complete, "{admitted:?}");
        assert_eq!(visible(&admitted), vec![cli_path(&inst)], "{admitted:?}");
        assert!(metadata(&admitted).is_empty(), "{admitted:?}");
        // A disabled goal view is refused: metadata only, a gap and no visible ledger.
        let (complete, refused) = collect(&disabled);
        assert!(!complete);
        assert!(refused
            .iter()
            .any(|e| matches!(e, Event::Gap { reason, .. } if reason.starts_with("ledger not read"))));
        assert!(visible(&refused).is_empty(), "{refused:?}");
        let listed = metadata(&refused);
        assert_eq!(listed.len(), 1, "{refused:?}");
        // Recovery confirms the admission under the spelling the refusal listed, so the
        // daemon can retire that entry.
        let (complete, recovered) = collect(&valid);
        assert!(complete, "{recovered:?}");
        assert_eq!(visible(&recovered), listed, "{recovered:?}");
        assert!(metadata(&recovered).is_empty(), "{recovered:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hardlink_dedup_omits_alias_seen_emits_delete_and_binds_representative_to_admitted_body() {
        let root = test_dir("hardlink-dedup");
        let a = root.join("a.md");
        let b = root.join("b.md");
        fs::write(&a, "shared hardlink body").unwrap();
        fs::hard_link(&a, &b).unwrap();
        let c = Config {
            roots: vec![Root {
                id: "r".into(),
                path: root.clone(),
            }],
            python: root.clone(),
            runtime: root.clone(),
            lineup: root.clone(),
            _legacy_timeout: None,
            metrics: root.clone(),
            exclude_paths: vec![],
            retained_text_bytes: MIB,
            process_memory_bytes: 512 * MIB,
        };
        let mut wire_buf = Vec::new();
        collect_to_writer(&c, "r", false, &[a.clone(), b.clone()], SCOPED_CAP, &|| false, &mut wire_buf).unwrap();
        let mut events = Vec::new();
        let mut cursor = std::io::Cursor::new(&wire_buf);
        while let Some(line) = wire::read_json_line(&mut cursor, MAX_WIRE).unwrap() {
            events.push(serde_json::from_slice::<Event>(&line).unwrap());
        }
        let id_a = format!("document:{}", normalized(&fs::canonicalize(&a).unwrap()));
        let id_b = format!("document:{}", normalized(&fs::canonicalize(&b).unwrap()));
        // Alias b.md must NEVER receive Seen, and MUST receive Delete + Gap.
        assert!(!events.iter().any(|e| matches!(e, Event::Seen { source_id } if source_id == &id_b)));
        assert!(events.iter().any(|e| matches!(e, Event::Seen { source_id } if source_id == &id_a)));
        assert!(events.iter().any(|e| matches!(e, Event::Delete { source_id, view } if source_id == &id_b && view == "index")));
        assert!(events.iter().any(|e| matches!(e, Event::Gap { reason, .. } if reason.contains("hardlink alias"))));
        assert_eq!(events.iter().filter(|e| matches!(e, Event::Upsert { .. })).count(), 1);

        // If the first name is rejected (e.g. excluded via exclude_paths) while the second hardlink
        // name remains eligible, the second name is admitted as the representative (never suppressed).
        let excluded_dir = root.join("first");
        let allowed_dir = root.join("second");
        fs::create_dir_all(&excluded_dir).unwrap();
        fs::create_dir_all(&allowed_dir).unwrap();
        let bad_name = excluded_dir.join("x.md");
        let good_name = allowed_dir.join("y.md");
        fs::write(&bad_name, "admitted via second hardlink").unwrap();
        fs::hard_link(&bad_name, &good_name).unwrap();
        let mut c2 = c.clone();
        c2.exclude_paths = vec![fs::canonicalize(&excluded_dir).unwrap()];
        let mut buf2 = Vec::new();
        collect_to_writer(&c2, "r", false, &[bad_name, good_name.clone()], SCOPED_CAP, &|| false, &mut buf2).unwrap();
        let mut events2 = Vec::new();
        let mut cur2 = std::io::Cursor::new(&buf2);
        while let Some(line) = wire::read_json_line(&mut cur2, MAX_WIRE).unwrap() {
            events2.push(serde_json::from_slice::<Event>(&line).unwrap());
        }
        let id_good = format!("document:{}", normalized(&fs::canonicalize(&good_name).unwrap()));
        assert!(events2.iter().any(|e| matches!(e, Event::Upsert { record } if record.source_id == id_good)));
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod hardlink_dedup_tests {
    use super::*;

    #[test]
    fn same_batch_hardlink_deduplicates_and_reports_alias_gap_with_delete() {
        let root = test_dir("col-hl");
        let a = root.join("a.md");
        let b = root.join("b.md");
        fs::write(&a, "shared hardlink body content").unwrap();
        fs::hard_link(&a, &b).unwrap();

        let cfg = Config {
            roots: vec![Root {
                id: "r".into(),
                path: root.clone(),
            }],
            python: PathBuf::from(concat!("X", ":/py.exe")),
            runtime: PathBuf::from(concat!("X", ":/rt")),
            lineup: PathBuf::from(concat!("X", ":/lineup-native.exe")),
            _legacy_timeout: None,
            metrics: PathBuf::from(concat!("X", ":/metrics.exe")),
            exclude_paths: vec![],
            retained_text_bytes: 64 * MIB,
            process_memory_bytes: 512 * MIB,
        };
        let mut out = Vec::new();
        {
            let mut collector = Collector {
                c: &cfg,
                root: &cfg.roots[0],
                stopped: &|| false,
                out: &mut out,
                budget: SCOPED_CAP,
                bytes: 0,
                complete: true,
                paths: HashSet::new(),
                identities: HashMap::new(),
                entries: 0,
                instances: HashSet::new(),
            };
            collector.walk(&a, 0).unwrap();
            collector.walk(&b, 0).unwrap();
            assert_eq!(collector.bytes, "shared hardlink body content".len() as u64);
        }
        let events: Vec<Event> = out
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice::<Event>(line).unwrap())
            .collect();
        let upserts: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, Event::Upsert { .. }))
            .collect();
        let deletes: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, Event::Delete { .. }))
            .collect();
        let alias_gaps: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, Event::Gap { reason, .. } if reason.contains("hardlink alias of")))
            .collect();
        assert_eq!(upserts.len(), 1, "only winning hardlink should be upserted");
        assert_eq!(deletes.len(), 1, "duplicate hardlink alias must emit stale Delete");
        assert_eq!(alias_gaps.len(), 1, "duplicate hardlink alias must emit hardlink alias Gap");
        let _ = fs::remove_dir_all(root);
    }
}

#[cfg(test)]
pub(crate) mod deletion_verification_tests {
    use super::*;

    #[cfg(windows)]
    pub(crate) fn icacls(path: &Path, args: &[&str]) -> Result<()> {
        crate::child_io::output_bounded(
            crate::child_io::system_command("icacls.exe")?.arg(path).args(args),
            64 * 1024,
            Duration::from_secs(15),
            &|| false,
        )
        .map(|_| ())
    }
    // Removes the test's deny entries even when an assertion fails.
    #[cfg(windows)]
    pub(crate) struct DenyGuard {
        pub(crate) sid: String,
        pub(crate) targets: Vec<PathBuf>,
    }
    #[cfg(windows)]
    impl Drop for DenyGuard {
        fn drop(&mut self) {
            // Targets list parents last and are restored in reverse: icacls must list a
            // directory to edit the entries of the files inside it.
            for t in self.targets.iter().rev() {
                let _ = icacls(t, &["/remove:d", &format!("*{}", self.sid)]);
            }
        }
    }
    // Whether any deny entry remains on the path, so tests prove they restored access.
    #[cfg(windows)]
    pub(crate) fn has_deny(path: &Path) -> bool {
        crate::child_io::output_bounded(
            crate::child_io::system_command("icacls.exe").unwrap().arg(path),
            64 * 1024,
            Duration::from_secs(15),
            &|| false,
        )
        .map(|out| String::from_utf8_lossy(&out).contains("(DENY)"))
        .unwrap_or(true)
    }

    #[cfg(windows)]
    #[test]
    fn unreadable_surviving_entry_is_an_inventory_gap_not_a_deletion() {
        let root = test_dir("inv-unreadable");
        let locked = root.join("locked");
        fs::create_dir(&locked).unwrap();
        let survivor = locked.join("survivor.key");
        let document = locked.join("survivor.md");
        let absent = locked.join("absent.key");
        fs::write(&survivor, "metadata-only secret-shaped file").unwrap();
        fs::write(&document, "indexed body").unwrap();
        let cfg = Config {
            roots: vec![Root {
                id: "r".into(),
                path: root.clone(),
            }],
            python: root.clone(),
            runtime: root.clone(),
            lineup: root.clone(),
            _legacy_timeout: None,
            metrics: root.clone(),
            exclude_paths: vec![],
            retained_text_bytes: MIB,
            process_memory_bytes: 512 * MIB,
        };
        let page = |p: &Path| {
            inventory_page(
                &cfg,
                "r",
                InventoryCursor {
                    path: p.to_path_buf(),
                    offset: 0,
                    revision: None,
                },
            )
            .unwrap()
        };
        let has_metadata = |events: &[Event]| events.iter().any(|e| matches!(e, Event::Metadata { .. }));
        assert!(has_metadata(&page(&survivor)));
        // A spelling the file system rejects (invalid name) is not proof of absence either.
        for invalid in [locked.join("bad*name.key"), locked.join("bad*name.md")] {
            let err = fs::symlink_metadata(&invalid).unwrap_err();
            assert_ne!(err.kind(), std::io::ErrorKind::NotFound, "{err}");
            let events = page(&invalid);
            assert!(!events.iter().any(|e| matches!(e, Event::DeletePath { .. })), "{events:?}");
            assert!(events.iter().any(|e| matches!(e, Event::Gap { reason, .. } if reason.contains("deletion not verified"))), "{events:?}");
        }
        let sid = crate::daemon::current_user_sid().unwrap();
        {
            let _guard = DenyGuard {
                sid: sid.clone(),
                targets: vec![survivor.clone(), document.clone(), locked.clone()],
            };
            icacls(&survivor, &["/deny", &format!("*{sid}:(RA)")]).unwrap();
            icacls(&document, &["/deny", &format!("*{sid}:(RA)")]).unwrap();
            icacls(&locked, &["/deny", &format!("*{sid}:(RD)")]).unwrap();
            // Both the metadata-only branch and the body branch of inventory.
            for unreadable in [&survivor, &document] {
                let err = fs::symlink_metadata(unreadable).unwrap_err();
                assert_ne!(err.kind(), std::io::ErrorKind::NotFound, "{err}");
                let events = page(unreadable);
                assert!(!events.iter().any(|e| matches!(e, Event::DeletePath { .. })), "{events:?}");
                // Not handed to body collection, where it would be treated as absent.
                assert!(
                    !events.iter().any(|e| matches!(e, Event::Inventory { files, .. } if files.iter().any(|(f, _)| f == unreadable))),
                    "{events:?}"
                );
                assert!(events.iter().any(|e| matches!(e, Event::Gap { reason, .. } if reason.contains("deletion not verified"))), "{events:?}");
                assert!(events.iter().any(|e| matches!(e, Event::Done { complete: false, .. })), "{events:?}");
            }
            // A truly absent sibling under the same restriction is still a deletion.
            let gone = page(&absent);
            assert!(gone.iter().any(|e| matches!(e, Event::DeletePath { path } if *path == cli_path(&absent))), "{gone:?}");
            assert!(gone.iter().any(|e| matches!(e, Event::Done { complete: true, .. })));
            // Body collection agrees with inventory.
            let mut out = Vec::new();
            collect_to_writer(&cfg, "r", false, &[survivor.clone(), document.clone()], SCOPED_CAP, &|| false, &mut out).unwrap();
            let body: Vec<Event> = out
                .split(|b| *b == b'\n')
                .filter(|l| !l.is_empty())
                .map(|l| serde_json::from_slice(l).unwrap())
                .collect();
            assert!(!body.iter().any(|e| matches!(e, Event::DeletePath { .. } | Event::Delete { .. })), "{body:?}");
        }
        for restored in [&survivor, &document, &locked] {
            assert!(!has_deny(restored), "{}", restored.display());
        }
        // Once access returns, a refresh reports the surviving entry again.
        assert!(has_metadata(&page(&survivor)));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn scoped_collection_deletes_only_confirmed_absences() {
        let root = test_dir("col-delete-verify");
        let cfg = Config {
            roots: vec![Root {
                id: "r".into(),
                path: root.clone(),
            }],
            python: root.clone(),
            runtime: root.clone(),
            lineup: root.clone(),
            _legacy_timeout: None,
            metrics: root.clone(),
            exclude_paths: vec![],
            retained_text_bytes: MIB,
            process_memory_bytes: 512 * MIB,
        };
        let gone = root.join("gone.md");
        // Metadata for this name fails with an error other than NotFound.
        let unreadable = root.join("bad*name.md");
        assert_ne!(
            fs::metadata(&unreadable).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        let mut out = Vec::new();
        collect_to_writer(&cfg, "r", false, &[gone.clone(), unreadable.clone()], SCOPED_CAP, &|| false, &mut out).unwrap();
        let events: Vec<Event> = out
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_slice(l).unwrap())
            .collect();
        let deleted: Vec<&String> = events
            .iter()
            .filter_map(|e| match e {
                Event::DeletePath { path } => Some(path),
                _ => None,
            })
            .collect();
        assert_eq!(deleted, vec![&cli_path(&gone)]);
        assert!(!events.iter().any(|e| matches!(e, Event::Delete { source_id, .. } if source_id.contains("bad*name"))));
        assert!(events.iter().any(|e| matches!(e, Event::Gap { path, reason } if *path == cli_path(&unreadable) && reason.contains("deletion not verified"))));
        assert!(events.iter().any(|e| matches!(e, Event::Done { complete: false, .. })));
        let _ = fs::remove_dir_all(&root);
    }
}
