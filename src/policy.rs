use crate::model::*;
pub use crate::path_spelling::{
    eligible, excluded, ledger_named, normalized, secret, short_name_spelling, within,
};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

pub fn canonical_allowed(path: &Path, roots: &[Root]) -> Result<PathBuf> {
    let p = fs::canonicalize(path)?;
    if secret(path)
        || secret(&p)
        || excluded(path)
        || excluded(&p)
        || !roots.iter().any(|r| within(&p, &r.path))
    {
        return Err("source outside permitted canonical roots or excluded".into());
    }
    Ok(p)
}
pub fn validate_config(mut c: Config) -> Result<Config> {
    if c.roots.is_empty() || c.roots.len() > 16 {
        return Err("configure 1..16 roots".into());
    }
    let mut paths = std::collections::HashSet::new();
    let mut ids = std::collections::HashSet::new();
    for r in &mut c.roots {
        if r.id.is_empty()
            || r.id.len() > 128
            || !r
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || !ids.insert(r.id.clone())
        {
            return Err("root IDs must be unique".into());
        }
        r.path = fs::canonicalize(&r.path)?;
        crate::child_io::volume_letter(&r.path)?;
        if secret(&r.path)
            || excluded(&r.path)
            || !r.path.is_dir()
            || !paths.insert(normalized(&r.path))
        {
            return Err("roots must be canonical unique permitted directories".into());
        }
    }
    for i in 0..c.roots.len() {
        for j in i + 1..c.roots.len() {
            if within(&c.roots[i].path, &c.roots[j].path)
                || within(&c.roots[j].path, &c.roots[i].path)
            {
                return Err("overlapping roots are unsupported".into());
            }
        }
    }
    if c.retained_text_bytes > 1024 * MIB
        || c.retained_text_bytes == 0
        || c.process_memory_bytes > 4096 * MIB
        || c.process_memory_bytes < 64 * MIB
    {
        return Err("text cap 1..1024 MiB; process guard 64..4096 MiB".into());
    }
    for p in [&c.python, &c.runtime, &c.metrics, &c.lineup] {
        if !p.is_absolute() || !control_safe(&p.to_string_lossy()) {
            return Err("control paths must be absolute and free of shell metacharacters".into());
        }
        let resolved = fs::canonicalize(p)?;
        if c.roots.iter().any(|r| within(&resolved, &r.path)) {
            return Err("control executables/runtime must be placed outside corpus roots".into());
        }
    }
    if !c.python.is_file()
        || !c
            .python
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        || !c.runtime.is_dir()
    {
        return Err("python must be a real .exe file; runtime must be a directory".into());
    }
    let mut magic = [0; 2];
    fs::File::open(&c.python)?.read_exact(&mut magic)?;
    if magic != *b"MZ" || [&c.metrics, &c.lineup].iter().any(|p| !p.is_file()) {
        return Err("python must be a Windows executable; control commands must be files".into());
    }
    // Resolve the queue once in the immutable startup configuration. Never send
    // collector frames through a shell launcher or a retired Python writer.
    let name = c
        .lineup
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let selected = if matches!(name.as_str(), "lineup" | "lineup.cmd" | "lineup.bat") {
        c.lineup.with_file_name("lineup-native.exe")
    } else if c
        .lineup
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
    {
        c.lineup.clone()
    } else {
        return Err("lineup must select a native .exe or its adjacent lineup launcher".into());
    };
    control_placement(&selected, &c)?;
    if !selected.is_file() {
        return Err("native lineup image missing; no script fallback".into());
    }
    fs::File::open(&selected)?.read_exact(&mut magic)?;
    if magic != *b"MZ" {
        return Err("lineup must be a Windows executable".into());
    }
    c.lineup = selected;
    if c.exclude_paths.iter().any(|p| !p.is_absolute()) {
        return Err("exclude_paths must be absolute".into());
    }
    for entry in &mut c.exclude_paths {
        if let Ok(canonical) = fs::canonicalize(&*entry) {
            *entry = canonical;
        }
    }
    let config_wire_len = serde_json::to_vec(&c)?.len() + 1;
    if config_wire_len > crate::wire::STDIN_FRAME_CAP {
        return Err("startup Config exceeds 1 MiB collector stdin frame budget".into());
    }
    Ok(c)
}
pub fn control_safe(s: &str) -> bool {
    !s.chars().any(|c| {
        matches!(
            c,
            '&' | '|' | '<' | '>' | '^' | '%' | '!' | '"' | '\r' | '\n' | '\0' | '(' | ')'
        )
    })
}
pub fn control_placement(p: &Path, c: &Config) -> Result<()> {
    let resolved = fs::canonicalize(p)?;
    if !p.is_absolute()
        || !control_safe(&p.to_string_lossy())
        || c.roots.iter().any(|r| within(&resolved, &r.path))
    {
        return Err(
            "executable/config must be absolute, shell-safe and outside corpus roots".into(),
        );
    }
    Ok(())
}
pub fn watch_path(path: &Path, c: &Config) -> bool {
    !excluded(path) && !c.exclude_paths.iter().any(|e| within(path, e))
}
/// Built-in or configured exclusion of a path the collector or its runtime would read.
pub fn configured_exclusion(path: &Path, c: &Config) -> bool {
    !watch_path(path, c)
}
pub fn watch_event(path: &Path, c: &Config) -> bool {
    if !watch_path(path, c) {
        return false;
    }
    secret(path)
        || eligible(path)
        || path.is_dir()
        || path.extension().is_none()
        || path.file_name().is_some_and(|n| {
            let n = n.to_string_lossy();
            n == "instance.json"
                || n == "ledger.json"
                || n.to_ascii_lowercase().starts_with("instan~")
                || n.to_ascii_lowercase().starts_with("ledger~")
                || n.ends_with(".journal.jsonl")
                || n.ends_with(".index.json")
        })
}
pub fn revision(meta: &fs::Metadata) -> String {
    format!(
        "{}:{}",
        meta.len(),
        meta.modified()
            .ok()
            .and_then(|v| v.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|v| v.as_nanos())
            .unwrap_or(0)
    )
}
pub fn stable_read_with_identity(
    path: &Path,
    c: &Config,
    budget: &mut u64,
    bytes: &mut u64,
) -> Result<(String, String, String)> {
    let p = canonical_allowed(path, &c.roots)?;
    if c.exclude_paths.iter().any(|e| within(&p, e)) {
        return Err("explicit exclusion".into());
    }
    let file = fs::File::open(&p)?;
    // Resolve the opened handle as well: refuse junction/symlink replacement races.
    let opened = crate::file_identity::opened_path(&file, &p)?;
    verify_opened_handle_path(&p, &opened, c)?;
    let before = file.metadata()?;
    let rev = revision(&before);
    if before.len() > MAX_FILE {
        return Err("document byte cap exceeded".into());
    }
    if before.len() > *budget {
        return Err("batch byte budget deferred; retry required".into());
    }
    let allowed = MAX_FILE.min(*budget);
    let mut data = Vec::new();
    let mut limited = file.take(allowed);
    let result = limited.read_to_end(&mut data);
    *bytes += data.len() as u64;
    *budget = budget.saturating_sub(data.len() as u64);
    result?;
    if data.len() as u64 != before.len() {
        return Err("read incomplete or file rewritten".into());
    }
    let file = limited.into_inner();
    let identity = crate::file_identity::identity(&file)?;
    let after = file.metadata()?;
    if rev != revision(&after) || rev != revision(&fs::metadata(&p)?) {
        return Err("rewrite: revision changed; retry required".into());
    }
    Ok((String::from_utf8(data)?, rev, identity))
}

pub fn verify_opened_handle_path(expected: &Path, opened: &Path, c: &Config) -> Result<()> {
    if normalized(opened) != normalized(expected)
        || secret(opened)
        || excluded(opened)
        || c.exclude_paths.iter().any(|e| within(opened, e))
        || !c.roots.iter().any(|r| within(opened, &r.path))
    {
        return Err("opened source escaped canonical policy".into());
    }
    Ok(())
}
pub fn stable_read(
    path: &Path,
    c: &Config,
    budget: &mut u64,
    bytes: &mut u64,
) -> Result<(String, String)> {
    let (text, rev, _identity) = stable_read_with_identity(path, c, budget, bytes)?;
    Ok((text, rev))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::child_io::bounded_read;
    fn native_lineup_config() -> Config {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root = test_dir(&format!("native-documents-{id}"));
        let control = test_dir(&format!("native-controls-{id}"));
        for name in ["python.exe", "metrics.exe", "lineup-native.exe"] {
            fs::write(control.join(name), b"MZ").unwrap();
        }
        Config {
            roots: vec![Root {
                id: "docs".into(),
                path: root,
            }],
            python: control.join("python.exe"),
            runtime: control.clone(),
            lineup: control.join("lineup-native.exe"),
            _legacy_timeout: None,
            metrics: control.join("metrics.exe"),
            exclude_paths: vec![],
            retained_text_bytes: MIB,
            process_memory_bytes: 512 * MIB,
        }
    }
    #[test]
    fn native_lineup_selects_adjacent_image_for_known_launchers() {
        let c = native_lineup_config();
        for name in ["lineup.cmd", "LINEUP.CMD", "lineup.bat", "lineup"] {
            let mut input = c.clone();
            input.lineup = c.runtime.join(name);
            fs::write(&input.lineup, "authored launcher; must not execute").unwrap();
            let checked = validate_config(input).unwrap();
            assert_eq!(checked.lineup, c.lineup, "{name}");
            assert_eq!(
                serde_json::to_vec(&checked).unwrap(),
                serde_json::to_vec(&validate_config(checked.clone()).unwrap()).unwrap()
            );
        }
    }
    #[test]
    fn native_lineup_requires_image_without_legacy_fallback() {
        let mut c = native_lineup_config();
        fs::remove_file(&c.lineup).unwrap();
        c.lineup = c.runtime.join("lineup.cmd");
        fs::write(&c.lineup, "authored old launcher").unwrap();
        assert!(validate_config(c).is_err());
    }
    #[test]
    fn native_lineup_rejects_retired_python_and_unknown_scripts() {
        let c = native_lineup_config();
        for name in ["lineup.py", "custom.cmd", "custom.bat", "custom"] {
            let mut input = c.clone();
            input.lineup = c.runtime.join(name);
            fs::write(&input.lineup, "authored script; never execute").unwrap();
            assert!(validate_config(input).is_err(), "{name}");
        }
    }
    #[test]
    fn native_lineup_keeps_explicit_executable_selection() {
        let mut c = native_lineup_config();
        c.lineup = c.runtime.join("selected-queue.EXE");
        fs::write(&c.lineup, b"MZ").unwrap();
        assert_eq!(validate_config(c.clone()).unwrap().lineup, c.lineup);
    }
    #[test]
    fn native_lineup_rejects_non_image_and_directory() {
        let c = native_lineup_config();
        fs::write(&c.lineup, "not an executable").unwrap();
        assert!(validate_config(c.clone()).is_err());
        fs::remove_file(&c.lineup).unwrap();
        fs::create_dir(&c.lineup).unwrap();
        assert!(validate_config(c).is_err());
    }
    #[test]
    fn native_lineup_keeps_control_placement_boundary() {
        let mut c = native_lineup_config();
        c.lineup = c.roots[0].path.join("lineup-native.exe");
        fs::write(&c.lineup, b"MZ").unwrap();
        assert!(validate_config(c).is_err());
    }
    #[test]
    fn controls_absolute_external_real_exe_and_ascii_root_ids() {
        let root = test_dir("config-root");
        let control = test_dir("config-controls");
        let mut c = Config {
            roots: vec![Root {
                id: "r-1_ok".into(),
                path: root.clone(),
            }],
            python: control.join("python.exe"),
            runtime: control.clone(),
            lineup: control.join("lineup-native.exe"),
            _legacy_timeout: None,
            metrics: control.join("metrics.exe"),
            exclude_paths: vec![],
            retained_text_bytes: MIB,
            process_memory_bytes: 512 * MIB,
        };
        // Owned executable stubs: qualification never depends on a workstation Python.
        for p in [&c.python, &c.lineup, &c.metrics] {
            fs::write(p, "MZ own fixture; never executed").unwrap();
        }
        assert!(validate_config(c.clone()).is_ok());
        for field in 0..4 {
            let mut bad = c.clone();
            let relative = PathBuf::from("relative.exe");
            match field {
                0 => bad.python = relative,
                1 => bad.runtime = relative,
                2 => bad.lineup = relative,
                _ => bad.metrics = relative,
            };
            assert!(validate_config(bad).is_err());
        }
        for id in ["x&calc", "x%PATH%", "名", "space id", "x.y"] {
            let mut bad = c.clone();
            bad.roots[0].id = id.into();
            assert!(validate_config(bad).is_err());
        }
        for ch in ['&', '|', '<', '>', '^', '%', '!', '"', '\n', '(', ')'] {
            assert!(!control_safe(&format!(concat!("D", ":/control/a{ch}b.exe"), ch = ch)));
        }
        assert!(control_safe("Program Files/example-tool.exe"));
        c.python = control.join("python.cmd");
        fs::write(&c.python, "MZ").unwrap();
        assert!(validate_config(c.clone()).is_err());
        c.python = control.join("fake.exe");
        fs::write(&c.python, "not PE").unwrap();
        assert!(validate_config(c.clone()).is_err());
        c.python = root.join("python.exe");
        fs::write(&c.python, "MZ").unwrap();
        assert!(validate_config(c.clone()).is_err());
        let config = root.join("config.json");
        fs::write(&config, "{}").unwrap();
        assert!(control_placement(&config, &c).is_err());
    }
    #[test]
    fn watcher_filters_excluded_events_before_jobs_but_keeps_secret_metadata() {
        let root = test_dir("event-filter");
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
            exclude_paths: vec![root.join("own-artifacts")],
            retained_text_bytes: MIB,
            process_memory_bytes: 512 * MIB,
        };
        for p in [
            ".git/config",
            "target/a.md",
            "build/a.txt",
            "own-artifacts/report.md",
            "output.exe",
            "config.json",
        ] {
            assert!(!watch_event(&root.join(p), &c), "{p}");
        }
        for p in [
            "visible.md",
            "private-secret.md",
            "instance.json",
            "ledger.json",
            "ledger.journal.jsonl",
            "INSTAN~1.JSO",
            "LEDGER~1.JSO",
            "deleted-directory",
        ] {
            assert!(watch_event(&root.join(p), &c), "{p}");
        }
    }
    #[test]
    fn stable_reader_checks_full_path_before_content_and_byte_admission() {
        let root = test_dir("read");
        let normal = root.join("normal.md");
        fs::write(&normal, "visible body").unwrap();
        let protected = root.join("parent-SECRET");
        fs::create_dir(&protected).unwrap();
        let child = protected.join("ordinary.md");
        fs::write(&child, "SYNTHETIC excluded content").unwrap();
        let c = Config {
            roots: vec![Root {
                id: "test".into(),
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
        let mut budget = 100;
        let mut bytes = 0;
        assert!(stable_read(&child, &c, &mut budget, &mut bytes).is_err());
        assert_eq!(bytes, 0);
        assert_eq!(budget, 100);
        budget = 4;
        assert!(stable_read(&normal, &c, &mut budget, &mut bytes).is_err());
        assert_eq!(bytes, 0);
        budget = 100;
        let (body, rev) = stable_read(&normal, &c, &mut budget, &mut bytes).unwrap();
        assert_eq!(body, "visible body");
        assert_eq!(bytes, 12);
        assert_eq!(budget, 88);
        fs::write(&normal, "a new longer revision").unwrap();
        assert_ne!(rev, revision(&fs::metadata(&normal).unwrap()));
    }
    #[test]
    fn validate_config_canonicalizes_exclusions_and_is_idempotent() {
        let mut c = native_lineup_config();
        let own = c.roots[0].path.join("own");
        fs::create_dir_all(&own).unwrap();
        let target = own.join("a.md");
        fs::write(&target, "excluded body").unwrap();
        let trailing = PathBuf::from(format!("{}/", crate::path_spelling::cli_path(&own)));
        let missing = PathBuf::from(format!("{}/", crate::path_spelling::cli_path(&c.roots[0].path.join("not-created-yet"))));
        c.exclude_paths = vec![trailing, missing];

        let once = validate_config(c).unwrap();
        let twice = validate_config(once.clone()).unwrap();
        assert_eq!(
            serde_json::to_vec(&once).unwrap(),
            serde_json::to_vec(&twice).unwrap(),
            "validate_config must be idempotent for pinned Config equality checks"
        );
        assert!(!watch_path(&target, &once));
        let mut budget = SCOPED_CAP;
        let mut bytes = 0;
        let err = stable_read(&target, &once, &mut budget, &mut bytes).unwrap_err();
        assert_eq!(err.to_string(), "explicit exclusion");

        let future_file = once.roots[0].path.join("not-created-yet").join("b.md");
        assert!(!watch_path(&future_file, &once));
    }

    #[test]
    fn full_components_are_secret() {
        for p in [
            concat!("D", ":/ok/PARENT-secret/innocent.md"),
            concat!("D", ":/TOKEN-store/child.txt"),
            concat!("D", ":/ok/.ENV.prod/x.md"),
            concat!("D", ":/ok/Oulipoly_Keys/x.md"),
            concat!("D", ":/ok/credentials/x.md"),
            concat!("D", ":/ok/PRIVATE.PEM/x.md"),
        ] {
            assert!(secret(Path::new(p)), "{p}");
            assert!(!eligible(Path::new(p)));
        }
        assert!(eligible(Path::new(concat!("D", ":/docs/normal.md"))));
    }
    #[test]
    fn caps_and_path_boundaries() {
        assert!(bounded_read(&b"12345"[..], 4).is_err());
        assert_eq!(bounded_read(&b"1234"[..], 4).unwrap(), b"1234");
        assert!(!within(Path::new(concat!("D", ":/docs-other/x")), Path::new(concat!("D", ":/docs"))));
        assert!(excluded(Path::new(concat!("D", ":/docs/late-view.txt"))));
        assert!(excluded(Path::new(concat!("D", ":/docs/.claude-x/projects/a.md"))));
    }
    #[test]
    fn stable_read_distinguishes_batch_budget_deferral_and_lock_files_ignored() {
        let root = test_dir("policy-deferral");
        let normal = root.join("doc.md");
        fs::write(&normal, "0123456789").unwrap();
        let c = Config {
            roots: vec![Root {
                id: "test".into(),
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
        let mut budget = 4;
        let mut bytes = 0;
        let err = stable_read(&normal, &c, &mut budget, &mut bytes).unwrap_err();
        assert_eq!(err.to_string(), "batch byte budget deferred; retry required");
        assert!(!watch_event(&root.join("ledger.json.lock"), &c));
        assert!(watch_event(&root.join("ledger.json"), &c));
    }
}

#[cfg(test)]
mod frame_and_handle_guard_tests {
    use super::*;

    fn test_cfg(root: PathBuf, exclude_paths: Vec<PathBuf>) -> Config {
        Config {
            roots: vec![Root {
                id: "r".into(),
                path: root,
            }],
            python: PathBuf::from(std::env::var("WORK_SEARCH_TEST_PYTHON").unwrap_or_else(|_| concat!("X", ":/py.exe").into())),
            runtime: PathBuf::from(std::env::var("WORK_SEARCH_TEST_RUNTIME").unwrap_or_else(|_| concat!("X", ":/rt").into())),
            lineup: PathBuf::from(concat!("X", ":/bin/lineup-native.exe")),
            _legacy_timeout: None,
            metrics: PathBuf::from(concat!("X", ":/bin/metrics.exe")),
            exclude_paths,
            retained_text_bytes: 64 * MIB,
            process_memory_bytes: 512 * MIB,
        }
    }

    #[test]
    fn verify_opened_handle_path_rejects_replacement_escape_and_exclusions() {
        let root = test_dir("opened-guard");
        let outside = test_dir("opened-outside");
        let excluded_dir = root.join("excluded_sub");
        fs::create_dir_all(&excluded_dir).unwrap();
        let good = root.join("note.md");
        let escaped = outside.join("note.md");
        let secret_file = root.join(".env");
        let excl_file = excluded_dir.join("note.md");
        let cfg = test_cfg(root.clone(), vec![excluded_dir.clone()]);

        verify_opened_handle_path(&good, &good, &cfg).unwrap();
        assert!(verify_opened_handle_path(&good, &escaped, &cfg).is_err());
        assert!(verify_opened_handle_path(&good, &secret_file, &cfg).is_err());
        assert!(verify_opened_handle_path(&excl_file, &excl_file, &cfg).is_err());

        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_dir_all(outside);
    }

    #[test]
    fn validate_config_rejects_oversized_stdin_config_frame() {
        let root = test_dir("cfg-cap-root");
        let ctrl = test_dir("cfg-cap-ctrl");
        let py = ctrl.join("python.exe");
        let lineup = ctrl.join("lineup-native.exe");
        let metrics = ctrl.join("metrics.exe");
        let runtime = ctrl.join("runtime");
        fs::create_dir_all(&runtime).unwrap();
        for exe in [&py, &lineup, &metrics] {
            fs::write(exe, b"MZ00").unwrap();
        }
        let mut excludes = Vec::new();
        for i in 0..16_000 {
            excludes.push(ctrl.join(format!("exclude-entry-{i:05}-padding-for-1mib-budget")));
        }
        let cfg = Config {
            roots: vec![Root {
                id: "r".into(),
                path: root.clone(),
            }],
            python: py,
            runtime,
            lineup,
            _legacy_timeout: None,
            metrics,
            exclude_paths: excludes,
            retained_text_bytes: 64 * MIB,
            process_memory_bytes: 512 * MIB,
        };
        let err = validate_config(cfg).unwrap_err();
        assert!(
            err.to_string().contains("1 MiB"),
            "expected 1 MiB config frame budget refusal, got: {err}"
        );
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_dir_all(ctrl);
    }
}
