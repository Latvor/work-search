mod child_io;
mod collector;
mod daemon;
mod engine;
mod file_identity;
mod model;
mod path_spelling;
mod policy;
mod watch;
mod windows;
mod wire;
use model::*;
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};
// Options and flags are read only before `--`; everything after it is literal.
fn before_delimiter(args: &[String]) -> &[String] {
    &args[..args.iter().position(|s| s == "--").unwrap_or(args.len())]
}
fn option(args: &[String], name: &str) -> Option<String> {
    before_delimiter(args)
        .windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
}
fn flag(args: &[String], name: &str) -> bool {
    before_delimiter(args).iter().any(|s| s == name)
}
// Options that take a value. Each may appear once, and its value must follow it
// before `--` and must not itself look like an option: an incomplete option is
// refused rather than treated as absent.
const VALUE_OPTIONS: &[&str] = &[
    "--config",
    "--state",
    "--events",
    "--root",
    "--kind",
    "--view",
    "--limit",
    "--byte-cap",
    "--stop-file",
];
fn validate_options(args: &[String]) -> Result<()> {
    let opts = before_delimiter(args);
    for name in VALUE_OPTIONS {
        let mut at = opts.iter().enumerate().filter(|(_, s)| s.as_str() == *name);
        let Some((i, _)) = at.next() else {
            continue;
        };
        if at.next().is_some() {
            return Err(format!("{name} given more than once").into());
        }
        if !opts.get(i + 1).is_some_and(|v| !v.starts_with("--")) {
            return Err(format!("{name} requires a value").into());
        }
    }
    Ok(())
}
#[derive(Debug, PartialEq, Eq)]
enum IngestForm {
    Serve,
    Events,
    OneShot,
}
// Each documented ingest form has one option set; a mixed set is refused instead
// of silently selecting collection.
fn ingest_form(args: &[String]) -> Result<IngestForm> {
    validate_options(args)?;
    let has = |name: &str| flag(args, name);
    match (
        has("--config"),
        has("--state"),
        has("--events"),
        flag(args, "--serve"),
        has("--root"),
    ) {
        (true, true, false, true, false) => Ok(IngestForm::Serve),
        (false, true, true, false, false) => Ok(IngestForm::Events),
        (true, false, false, false, _) => Ok(IngestForm::OneShot),
        _ => Err("conflicting ingest options: use --config FILE --state FILE --serve, --state FILE --events FILE, or --config FILE [--root ID]".into()),
    }
}
// The options each command form accepts. Anything else before `--` is refused, so an
// option documented for another command is never silently ignored.
struct Grammar {
    usage: &'static str,
    values: &'static [&'static str],
    flags: &'static [&'static str],
    // One literal may follow: query TEXT at position 1, or exactly one after `--`.
    literal: bool,
}
fn grammar(command: &str, form: Option<&IngestForm>) -> Result<Grammar> {
    let g = |usage, values, flags, literal| Grammar {
        usage,
        values,
        flags,
        literal,
    };
    Ok(match (command, form) {
        ("ingest", Some(IngestForm::Serve)) => g("ingest --config FILE --state FILE --serve", &["--config", "--state"], &["--serve"], false),
        ("ingest", Some(IngestForm::Events)) => g("ingest --state FILE --events FILE", &["--state", "--events"], &[], false),
        ("ingest", Some(IngestForm::OneShot)) => g("ingest --config FILE [--root ID]", &["--config", "--root"], &[], false),
        ("query", _) => g("query TEXT --state FILE [--kind K] [--root ID] [--view index] [--limit N] [--json]", &["--state", "--kind", "--root", "--view", "--limit"], &["--json"], true),
        ("status" | "stop", _) => g("status|stop --state FILE [--json]", &["--state"], &["--json"], false),
        ("reconcile", _) => g("reconcile --state FILE --root ID [--json]", &["--state", "--root"], &["--json"], false),
        ("collect", _) => g("collect (internal)", &["--config", "--root", "--byte-cap", "--stop-file"], &["--config-stdin", "--full", "--paths-stdin", "--inventory"], false),
        _ => return Err("unknown command; use --help".into()),
    })
}
fn validate_command_args(args: &[String], form: Option<&IngestForm>) -> Result<()> {
    let command = args.first().map(String::as_str).unwrap_or("help");
    let g = grammar(command, form)?;
    let opts = before_delimiter(args);
    let delimited = opts.len() < args.len();
    let mut seen_flags: Vec<&str> = Vec::new();
    let mut i = 1;
    while i < opts.len() {
        let arg = opts[i].as_str();
        if g.values.contains(&arg) {
            // validate_options already proved the value is present.
            i += 2;
        } else if g.flags.contains(&arg) {
            // A repeated flag is refused like a repeated option, never collapsed.
            if seen_flags.contains(&arg) {
                return Err(format!("{arg} given more than once").into());
            }
            seen_flags.push(arg);
            i += 1;
        } else if arg.starts_with("--") {
            return Err(format!("{arg} is not accepted by `{}`", g.usage).into());
        } else if g.literal && i == 1 && !delimited {
            i += 1;
        } else {
            return Err(format!("unexpected argument {arg:?} for `{}`", g.usage).into());
        }
    }
    if delimited && !g.literal {
        return Err(format!("`{}` takes no literal after --", g.usage).into());
    }
    Ok(())
}
// A collector serving one root revalidates only that root, so an unavailable
// sibling root cannot stop a healthy root's collection. Startup already checked
// the whole configuration, including root overlap.
fn pinned_collector_config(pinned: Config, root: Option<&str>) -> Result<Config> {
    let pinned = match root {
        Some(id) => Config {
            roots: vec![pinned
                .roots
                .iter()
                .find(|r| r.id == id)
                .cloned()
                .ok_or("unknown root")?],
            ..pinned
        },
        None => pinned,
    };
    let checked = policy::validate_config(pinned.clone())?;
    if serde_json::to_vec(&pinned)? != serde_json::to_vec(&checked)? {
        return Err("startup Config path changed; restart required".into());
    }
    Ok(checked)
}
fn required(args: &[String], name: &str) -> Result<String> {
    option(args, name).ok_or_else(|| format!("{name} required").into())
}
fn load_config(path: &Path) -> Result<Config> {
    policy::validate_config(serde_json::from_slice(&child_io::bounded_read(
        fs::File::open(path)?,
        1024 * 1024,
    )?)?)
}
fn query_text(args: &[String]) -> Result<&str> {
    if let Some(i) = args.iter().position(|s| s == "--") {
        return match &args[i + 1..] {
            [literal] => Ok(literal.as_str()),
            [] => Err("query literal required after --".into()),
            _ => Err("exactly one query literal follows --; quote it".into()),
        };
    }
    args.get(1)
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .ok_or_else(|| "query TEXT required (use -- before flag-like literals)".into())
}
fn ingest_events_file(state_path: &Path, events_path: &Path) -> Result<Value> {
    let pinned = daemon::read_state(state_path)?;
    let file = fs::File::open(events_path)?;
    let mut reader = std::io::BufReader::new(file);
    let mut accepted = 0usize;
    let mut line_no = 0usize;
    loop {
        let line = match wire::read_json_line(&mut reader, MAX_WIRE) {
            Ok(Some(bytes)) => {
                line_no += 1;
                bytes
            }
            Ok(None) => break,
            Err(e) => {
                return Err(format!(
                    "neutral ingest failed: outcome=locally_rejected accepted={accepted} line={} receiver_pid={} error={e}",
                    line_no + 1,
                    pinned.pid
                )
                .into());
            }
        };
        let event: Value = serde_json::from_slice(&line).map_err(|e| {
            format!(
                "neutral ingest failed: outcome=locally_rejected accepted={accepted} line={line_no} receiver_pid={} error={e}",
                pinned.pid
            )
        })?;
        // Verify the discovery file still names the exact same daemon receiver instance so
        // an in-memory daemon restart never splits one invocation across two distinct indexes.
        let current = daemon::read_state(state_path).map_err(|e| {
            format!(
                "neutral ingest failed: outcome=receiver_unavailable accepted={accepted} line={line_no} receiver_pid={} error={e}",
                pinned.pid
            )
        })?;
        if current.pid != pinned.pid
            || current.address != pinned.address
            || current.capability != pinned.capability
        {
            return Err(format!(
                "neutral ingest failed: outcome=receiver_changed accepted={accepted} line={line_no} pinned_pid={} current_pid={}",
                pinned.pid, current.pid
            )
            .into());
        }
        match daemon::client_pinned(&pinned, "ingest", event) {
            Ok(_) => accepted += 1,
            Err(daemon::PinnedClientError::DaemonRejected(e)) => {
                return Err(format!(
                    "neutral ingest failed: outcome=rejected_by_daemon accepted={accepted} line={line_no} receiver_pid={} error={e}",
                    pinned.pid
                )
                .into());
            }
            Err(daemon::PinnedClientError::UncertainAfterSend(e)) => {
                return Err(format!(
                    "neutral ingest failed: outcome=uncertain_after_send accepted={accepted} line={line_no} receiver_pid={} error={e}",
                    pinned.pid
                )
                .into());
            }
            Err(e) => {
                return Err(format!(
                    "neutral ingest failed: outcome=transport_error accepted={accepted} line={line_no} receiver_pid={} error={e}",
                    pinned.pid
                )
                .into());
            }
        }
    }
    Ok(json!({"accepted": accepted, "receiver_pid": pinned.pid}))
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map(String::as_str).unwrap_or("help");
    if matches!(command, "help" | "--help" | "-h") {
        println!("work-search ingest --config FILE --state FILE --serve\nwork-search ingest --state FILE --events FILE\nwork-search query TEXT --state FILE [--kind document|ledger|session] [--root ID] [--view index] [--limit N] [--json]\nwork-search status|stop --state FILE [--json]\nwork-search reconcile --state FILE --root ID [--json]\nwork-search ingest --config FILE [--root ID] (one-shot neutral events; launch through lineup)\nInternal: collect --config FILE --root ID [--full] [--paths-stdin]");
        return Ok(());
    }
    validate_options(&args)?;
    let ingest = if command == "ingest" {
        Some(ingest_form(&args)?)
    } else {
        None
    };
    validate_command_args(&args, ingest.as_ref())?;
    if command == "collect" || ingest == Some(IngestForm::OneShot) {
        let mut stdin = std::io::stdin().lock();
        let c = if flag(&args, "--config-stdin") {
            let pinned: Config = serde_json::from_slice(
                &wire::read_json_line(&mut stdin, 1024 * 1024)?
                    .ok_or("missing pinned Config frame")?,
            )?;
            pinned_collector_config(pinned, option(&args, "--root").as_deref())?
        } else {
            let p = PathBuf::from(required(&args, "--config")?);
            let c = load_config(&p)?;
            policy::control_placement(&p, &c)?;
            c
        };
        let stop_file = if command == "collect" {
            option(&args, "--stop-file").map(PathBuf::from)
        } else {
            None
        };
        let stopped = || stop_file.as_deref().is_some_and(Path::exists);
        let emit_failure = |root_opt: Option<&str>, err: &(dyn std::error::Error + 'static)| {
            if let Some(root) = root_opt {
                let mut code = err.to_string();
                if code.len() > 256 {
                    let mut n = 256;
                    while !code.is_char_boundary(n) {
                        n -= 1;
                    }
                    code.truncate(n);
                }
                let failed = Event::Failed {
                    root: root.to_owned(),
                    class: child_io::failure_class(err),
                    code,
                };
                let mut stdout = std::io::stdout().lock();
                let _ = wire::write_json_line(&mut stdout, &failed, MAX_WIRE);
            }
        };
        if flag(&args, "--inventory") {
            let root_id = required(&args, "--root")?;
            let inv_res: Result<()> = (|| {
                let cursors: Vec<InventoryCursor> = serde_json::from_slice(
                    &wire::read_json_line(&mut stdin, 1024 * 1024)?
                        .ok_or("missing inventory cursor")?,
                )?;
                child_io::gate(&c, &root_id, &stopped)?;
                if cursors.len() > 32 {
                    return Err("inventory cursor count bound".into());
                }
                for cursor in cursors {
                    if stopped() {
                        return Err("collector stopped".into());
                    }
                    let mut stdout = std::io::stdout().lock();
                    for event in collector::inventory_page(&c, &root_id, cursor)? {
                        wire::write_json_line(&mut stdout, &event, MAX_WIRE)?;
                    }
                }
                Ok(())
            })();
            if let Err(e) = inv_res {
                emit_failure(Some(&root_id), e.as_ref());
                return Err(e);
            }
            return Ok(());
        }
        let paths: Vec<PathBuf> = if flag(&args, "--paths-stdin") {
            serde_json::from_slice(
                &wire::read_json_line(&mut stdin, 1024 * 1024)?.ok_or("missing paths frame")?,
            )?
        } else {
            vec![]
        };
        let full = command == "ingest" || flag(&args, "--full");
        let mut budget = option(&args, "--byte-cap")
            .map(|s| s.parse::<u64>())
            .transpose()?
            .unwrap_or(if full { FULL_CAP } else { SCOPED_CAP });
        if let Some(root) = option(&args, "--root") {
            if let Err(e) = collector::collect(&c, &root, full, &paths, budget, &stopped) {
                emit_failure(Some(&root), e.as_ref());
                return Err(e);
            }
        } else {
            for root in &c.roots {
                match collector::collect(&c, &root.id, full, &paths, budget, &stopped) {
                    Ok(used) => budget = budget.saturating_sub(used),
                    Err(e) => {
                        emit_failure(Some(&root.id), e.as_ref());
                        return Err(e);
                    }
                }
            }
        }
        return Ok(());
    }
    let state = PathBuf::from(required(&args, "--state")?);
    if ingest == Some(IngestForm::Serve) {
        let p = fs::canonicalize(required(&args, "--config")?)?;
        let c = load_config(&p)?;
        policy::control_placement(&p, &c)?;
        policy::control_placement(&std::env::current_exe()?, &c)?;
        return daemon::serve(c, p, state);
    }
    let value = match command {
        "query" => {
            let text = query_text(&args)?;
            let limit = option(&args, "--limit")
                .map(|s| s.parse::<u64>())
                .transpose()?
                .unwrap_or(20);
            daemon::client(
                &state,
                "query",
                json!({"text":text,"kind":option(&args,"--kind"),"root":option(&args,"--root"),"view":option(&args,"--view").unwrap_or("index".into()),"limit":limit}),
            )?
        }
        "status" | "stop" => daemon::client(&state, command, Value::Null)?,
        "reconcile" => daemon::client(&state, command, json!({"root":required(&args,"--root")?}))?,
        "ingest" => ingest_events_file(&state, &PathBuf::from(required(&args, "--events")?))?,
        _ => return Err("unknown command; use --help".into()),
    };
    if flag(&args, "--json") || command != "query" {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        for hit in value["hits"].as_array().ok_or("missing hits")? {
            println!("{}", hit["locator"]);
        }
        println!(
            "{} located hits; inspect status for coverage",
            value["total"]
        );
    }
    if command == "status" && value["healthy"] != true {
        return Err("one or more roots unavailable; see status JSON".into());
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("work-search: {e}");
        std::process::exit(1);
    }
}
#[cfg(test)]
mod cli_tests {
    use super::*;
    #[test]
    fn delimiter_separates_literal_from_options() {
        let args: Vec<String> = [
            "query",
            "--state",
            "state.json",
            "--json",
            "--",
            "--consumer index --root fake",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(query_text(&args).unwrap(), "--consumer index --root fake");
        assert_eq!(option(&args, "--state"), Some("state.json".into()));
        assert_eq!(option(&args, "--root"), None);
    }
}

#[cfg(test)]
mod dispatch_contract_tests {
    use super::*;
    fn argv(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn ingest_forms_are_exclusive_and_flags_stop_at_the_delimiter() {
        assert_eq!(
            ingest_form(&argv(&["ingest", "--config", "c", "--state", "s", "--serve"])).unwrap(),
            IngestForm::Serve
        );
        assert_eq!(
            ingest_form(&argv(&["ingest", "--state", "s", "--events", "e"])).unwrap(),
            IngestForm::Events
        );
        assert_eq!(ingest_form(&argv(&["ingest", "--config", "c"])).unwrap(), IngestForm::OneShot);
        assert_eq!(
            ingest_form(&argv(&["ingest", "--config", "c", "--root", "r"])).unwrap(),
            IngestForm::OneShot
        );
        for bad in [
            &["ingest", "--config", "c", "--events", "e"][..],
            &["ingest", "--config", "c", "--state", "s", "--events", "e"],
            &["ingest", "--config", "c", "--state", "s"],
            &["ingest", "--config", "c", "--state", "s", "--serve", "--events", "e"],
            &["ingest", "--config", "c", "--state", "s", "--serve", "--root", "r"],
            &["ingest", "--config", "c", "--serve"],
            &["ingest", "--state", "s", "--serve"],
            &["ingest", "--state", "s"],
            &["ingest"],
        ] {
            assert!(ingest_form(&argv(bad)).is_err(), "{bad:?}");
        }
        // A literal after -- is never a flag or option.
        let literal_json = argv(&["query", "--state", "s", "--", "--json"]);
        assert!(!flag(&literal_json, "--json"));
        assert_eq!(query_text(&literal_json).unwrap(), "--json");
        let real_json = argv(&["query", "--state", "s", "--json", "--", "--serve"]);
        assert!(flag(&real_json, "--json"));
        assert!(!flag(&real_json, "--serve"));
        assert_eq!(
            ingest_form(&argv(&["ingest", "--config", "c", "--", "--serve"])).unwrap(),
            IngestForm::OneShot
        );
        // An option whose value is missing, is a flag, or is repeated is refused, not ignored.
        for bad in [
            &["ingest", "--config", "c", "--state"][..],
            &["ingest", "--config", "c", "--events"],
            &["ingest", "--config", "c", "--root"],
            &["ingest", "--config", "c", "--root", "--", "r"],
            &["ingest", "--config", "--serve"],
            &["ingest", "--config", "c", "--root", "a", "--root", "b"],
            &["ingest", "--state", "s", "--events", "--json"],
        ] {
            assert!(ingest_form(&argv(bad)).is_err(), "{bad:?}");
        }
        assert!(validate_options(&argv(&["query", "--state", "s", "--limit"])).is_err());
        assert!(validate_options(&argv(&["query", "--state", "s", "--kind", "--json", "x"])).is_err());
        assert!(validate_options(&argv(&["reconcile", "--state", "s", "--root"])).is_err());
        assert!(validate_options(&argv(&["query", "--state", "s", "--", "--root"])).is_ok());
        assert!(validate_options(&argv(&[
            "collect", "--config-stdin", "--stop-file", concat!("X", ":/t/requested"), "--root", "r",
            "--byte-cap", "10", "--full", "--paths-stdin",
        ]))
        .is_ok());
        // Each form accepts only its own documented options.
        let accepts = |v: &[&str]| {
            let a = argv(v);
            let form = if a[0] == "ingest" { Some(ingest_form(&a)?) } else { None };
            validate_command_args(&a, form.as_ref())
        };
        for good in [
            &["ingest", "--config", "c", "--state", "s", "--serve"][..],
            &["ingest", "--state", "s", "--events", "e"],
            &["ingest", "--config", "c"],
            &["ingest", "--config", "c", "--root", "a"],
            &["query", "text", "--state", "s", "--kind", "document", "--root", "a", "--view", "index", "--limit", "5", "--json"],
            &["query", "--state", "s", "--json", "--", "--root"],
            &["status", "--state", "s", "--json"],
            &["stop", "--state", "s"],
            &["reconcile", "--state", "s", "--root", "a", "--json"],
            &["collect", "--config-stdin", "--stop-file", concat!("X", ":/t/requested"), "--root", "r", "--byte-cap", "10", "--full", "--inventory"],
        ] {
            assert!(accepts(good).is_ok(), "{good:?}: {:?}", accepts(good).err());
        }
        assert!(accepts(&["ingest", "--config", "c", "--root", "A", "--limit", "12"])
            .unwrap_err()
            .to_string()
            .contains("--limit is not accepted"));
        for bad in [
            &["ingest", "--config", "c", "--json"][..],
            &["ingest", "--config", "c", "--kind", "document"],
            &["ingest", "--config", "c", "--full"],
            &["ingest", "--config", "c", "--config-stdin"],
            &["ingest", "--config", "c", "--byte-cap", "1"],
            &["ingest", "--config", "c", "--stop-file", "f"],
            &["ingest", "--config", "c", "--inventory"],
            &["ingest", "--config", "c", "extra"],
            &["ingest", "--config", "c", "--", "x"],
            &["ingest", "--config", "c", "--state", "s", "--serve", "--json"],
            &["ingest", "--config", "c", "--state", "s", "--serve", "--limit", "1"],
            &["ingest", "--state", "s", "--events", "e", "--kind", "document"],
            &["status", "--state", "s", "--root", "a"],
            &["status", "extra", "--state", "s"],
            &["status", "--state", "s", "--", "x"],
            &["stop", "--state", "s", "--limit", "1"],
            &["reconcile", "--state", "s", "--root", "a", "--kind", "document"],
            &["query", "text", "--state", "s", "--events", "e"],
            &["query", "text", "--state", "s", "--serve"],
            &["query", "text", "--state", "s", "--full"],
            &["query", "text", "--state", "s", "--", "other"],
            &["nonsense", "--state", "s"],
            &["ingest", "--config", "c", "--state", "s", "--serve", "--serve"],
            &["query", "text", "--state", "s", "--json", "--json"],
            &["status", "--state", "s", "--json", "--json"],
            &["stop", "--state", "s", "--json", "--json"],
            &["reconcile", "--state", "s", "--root", "a", "--json", "--json"],
            &["collect", "--config-stdin", "--config-stdin", "--root", "r"],
            &["collect", "--config-stdin", "--root", "r", "--full", "--full"],
        ] {
            assert!(accepts(bad).is_err(), "{bad:?}");
        }
        assert!(accepts(&["status", "--state", "s", "--json", "--json"])
            .unwrap_err()
            .to_string()
            .contains("--json given more than once"));
        // A flag spelled as the query literal after -- is not a repeat.
        assert!(accepts(&["query", "--state", "s", "--json", "--", "--json"]).is_ok());
        assert!(query_text(&argv(&["query", "--state", "s", "--", "a", "b"])).is_err());
        assert!(query_text(&argv(&["query", "--state", "s", "--"])).is_err());
    }

    #[test]
    fn collector_revalidates_only_its_root_so_an_unavailable_sibling_cannot_block_it() {
        let a = test_dir("pin-root-a");
        let b = test_dir("pin-root-b");
        let control = test_dir("pin-controls");
        for name in ["python.exe", "metrics.exe", "lineup-native.exe"] {
            fs::write(control.join(name), b"MZ").unwrap();
        }
        let pinned = policy::validate_config(Config {
            roots: vec![
                Root {
                    id: "a".into(),
                    path: a.clone(),
                },
                Root {
                    id: "b".into(),
                    path: b.clone(),
                },
            ],
            python: control.join("python.exe"),
            runtime: control.clone(),
            lineup: control.join("lineup-native.exe"),
            _legacy_timeout: None,
            metrics: control.join("metrics.exe"),
            exclude_paths: vec![],
            retained_text_bytes: MIB,
            process_memory_bytes: 512 * MIB,
        })
        .unwrap();
        fs::remove_dir_all(&b).unwrap();
        assert!(
            pinned_collector_config(pinned.clone(), None).is_err(),
            "whole-config revalidation still sees the missing sibling"
        );
        let scoped = pinned_collector_config(pinned.clone(), Some("a")).unwrap();
        assert_eq!(scoped.roots.len(), 1);
        assert_eq!(scoped.roots[0].id, "a");
        assert!(pinned_collector_config(pinned.clone(), Some("b")).is_err());
        assert!(pinned_collector_config(pinned.clone(), Some("unknown")).is_err());
        let mut respelled = pinned.clone();
        respelled.roots[0].path = PathBuf::from(path_spelling::cli_path(&a));
        assert_ne!(respelled.roots[0].path, pinned.roots[0].path);
        assert!(pinned_collector_config(respelled, Some("a"))
            .unwrap_err()
            .to_string()
            .contains("restart required"));
        let _ = fs::remove_dir_all(&a);
        let _ = fs::remove_dir_all(&control);
    }
}

#[cfg(test)]
mod neutral_ingest_continuity_tests {
    use super::*;
    use std::net::TcpListener;

    fn write_test_state(path: &Path, addr: std::net::SocketAddr, cap: &str, pid: u32) {
        let s = json!({
            "address": addr.to_string(),
            "capability": cap,
            "pid": pid,
            "protocol": 1
        });
        fs::write(path, serde_json::to_vec(&s).unwrap()).unwrap();
    }

    #[test]
    fn neutral_ingest_distinguishes_malformed_line_lost_reply_and_receiver_replacement() {
        let dir = test_dir("ingest-continuity");
        let state_path = dir.join("state.json");
        let events_path = dir.join("events.jsonl");

        // (1) Valid line 1 followed by malformed JSON line 2 -> line 1 accepted, line 2 locally_rejected.
        let listener1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr1 = listener1.local_addr().unwrap();
        write_test_state(&state_path, addr1, "cap-1", 1001);
        let srv1 = std::thread::spawn(move || {
            let (mut s, _) = listener1.accept().unwrap();
            let _ = wire::read_json_line_deadline(&mut s, MAX_WIRE, std::time::Duration::from_secs(2)).unwrap();
            wire::write_json_line_deadline(&mut s, &json!({"accepted": true, "pid": 1001}), MAX_WIRE, std::time::Duration::from_secs(2)).unwrap();
        });
        fs::write(&events_path, "{\"op\":\"delete\",\"source_id\":\"s1\",\"view\":\"index\"}\nnot-json\n").unwrap();
        let err1 = ingest_events_file(&state_path, &events_path).unwrap_err().to_string();
        srv1.join().unwrap();
        assert!(err1.contains("outcome=locally_rejected"), "{err1}");
        assert!(err1.contains("accepted=1"), "{err1}");
        assert!(err1.contains("line=2"), "{err1}");

        // (2) Reply lost after publish on line 2 -> accepted=1, line=2, outcome=uncertain_after_send.
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = listener2.local_addr().unwrap();
        write_test_state(&state_path, addr2, "cap-2", 1002);
        let srv2 = std::thread::spawn(move || {
            let (mut s1, _) = listener2.accept().unwrap();
            let _ = wire::read_json_line_deadline(&mut s1, MAX_WIRE, std::time::Duration::from_secs(2)).unwrap();
            wire::write_json_line_deadline(&mut s1, &json!({"accepted": true, "pid": 1002}), MAX_WIRE, std::time::Duration::from_secs(2)).unwrap();
            let (mut s2, _) = listener2.accept().unwrap();
            let _ = wire::read_json_line_deadline(&mut s2, MAX_WIRE, std::time::Duration::from_secs(2)).unwrap();
            // Drop socket without replying to simulate lost reply after publish.
        });
        fs::write(
            &events_path,
            "{\"op\":\"delete\",\"source_id\":\"s1\",\"view\":\"index\"}\n{\"op\":\"delete\",\"source_id\":\"s2\",\"view\":\"index\"}\n",
        )
        .unwrap();
        let err2 = ingest_events_file(&state_path, &events_path).unwrap_err().to_string();
        srv2.join().unwrap();
        assert!(err2.contains("outcome=uncertain_after_send"), "{err2}");
        assert!(err2.contains("accepted=1"), "{err2}");
        assert!(err2.contains("line=2"), "{err2}");

        // (3) Daemon replaced at same state path between line 1 and line 2 -> fails closed with receiver_changed.
        let listener3 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr3 = listener3.local_addr().unwrap();
        let state_for_srv = state_path.clone();
        write_test_state(&state_path, addr3, "cap-3", 1003);
        let srv3 = std::thread::spawn(move || {
            let (mut s1, _) = listener3.accept().unwrap();
            let _ = wire::read_json_line_deadline(&mut s1, MAX_WIRE, std::time::Duration::from_secs(2)).unwrap();
            // Simulate daemon replacement overwriting state.json with a new PID/capability before line 2.
            write_test_state(&state_for_srv, addr3, "cap-new", 2004);
            wire::write_json_line_deadline(&mut s1, &json!({"accepted": true, "pid": 1003}), MAX_WIRE, std::time::Duration::from_secs(2)).unwrap();
        });
        let err3 = ingest_events_file(&state_path, &events_path).unwrap_err().to_string();
        srv3.join().unwrap();
        assert!(err3.contains("outcome=receiver_changed"), "{err3}");
        assert!(err3.contains("accepted=1"), "{err3}");
        assert!(err3.contains("line=2"), "{err3}");
        assert!(err3.contains("pinned_pid=1003") && err3.contains("current_pid=2004"), "{err3}");

        let _ = fs::remove_dir_all(dir);
    }
}
