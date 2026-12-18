use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
pub const MIB: u64 = 1024 * 1024;
pub const MAX_FILE: u64 = 8 * MIB;
pub const FULL_CAP: u64 = 2048 * MIB;
pub const SCOPED_CAP: u64 = 256 * MIB;
pub const MAX_WIRE: usize = 10 * 1024 * 1024;
pub const MAX_RECORDS: usize = 200_000;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Locator {
    Document {
        path: String,
        line: usize,
        #[serde(default)]
        aliases: Vec<String>,
    },
    Ledger {
        ledger: String,
        seq: u64,
        entry_id: String,
    },
    Session {
        session_id: String,
        copy_id: String,
        turn_id: String,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub source_id: String,
    pub kind: String,
    pub root: String,
    pub locator: Locator,
    pub revision: String,
    pub view: String,
    pub text: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub instance: String,
    #[serde(default)]
    pub supersedes: Vec<String>,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    Deferred,
    Transient,
    Permanent,
}

impl FailureClass {
    pub fn strongest(current: Option<Self>, next: Self) -> Self {
        match (current, next) {
            (Some(Self::Permanent), _) | (_, Self::Permanent) => Self::Permanent,
            (Some(Self::Transient), _) | (_, Self::Transient) => Self::Transient,
            _ => Self::Deferred,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Event {
    Upsert {
        record: Record,
    },
    Delete {
        source_id: String,
        view: String,
    },
    LedgerInvalidated {
        instance: String,
    },
    LedgerVisible {
        ledger: String,
        source_ids: Vec<String>,
        // The instance whose admission this successful view confirms, spelled as in any
        // metadata-only frame an earlier refused admission of it sent.
        instance: String,
    },
    DeletePath {
        path: String,
    },
    // Collector control messages are never accepted by the public neutral API.
    Seen {
        source_id: String,
    },
    Metadata {
        path: String,
        size: u64,
        modified: String,
    },
    Gap {
        path: String,
        reason: String,
    },
    Done {
        root: String,
        bytes_read: u64,
        complete: bool,
    },
    Inventory {
        files: Vec<(PathBuf, u64)>,
        directories: Vec<InventoryCursor>,
    },
    Failed {
        root: String,
        class: FailureClass,
        code: String,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InventoryCursor {
    pub path: PathBuf,
    pub offset: usize,
    pub revision: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Root {
    pub id: String,
    pub path: PathBuf,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub roots: Vec<Root>,
    pub python: PathBuf,
    pub runtime: PathBuf,
    pub lineup: PathBuf,
    // Accept existing configurations that still name the retired wrapper.
    #[serde(default, rename = "timeout", skip_serializing)]
    pub _legacy_timeout: Option<PathBuf>,
    pub metrics: PathBuf,
    #[serde(default)]
    pub exclude_paths: Vec<PathBuf>,
    #[serde(default = "default_text_cap")]
    pub retained_text_bytes: u64,
    #[serde(default = "default_ram_cap")]
    pub process_memory_bytes: u64,
}
fn default_text_cap() -> u64 {
    64 * MIB
}
fn default_ram_cap() -> u64 {
    512 * MIB
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RootStatus {
    pub watching: bool,
    pub stale: bool,
    pub queued: bool,
    pub overflow: u64,
    pub generation: u64,
    pub last_success_ms: u64,
    pub last_change_ms: u64,
    pub bytes_read: u64,
    #[serde(default)]
    pub logical_bytes_incomplete: bool,
    pub process_read_bytes: u64,
    pub collector_cpu_seconds: f64,
    pub collector_peak_commit_bytes: u64,
    pub gate: String,
    pub gaps: Vec<String>,
    /// Display list of parked scoped paths: up to 256 entries, each at most 1024 bytes.
    #[serde(default)]
    pub parked: Vec<String>,
    /// Number of parked paths retained at full spelling, including those not displayed.
    #[serde(default)]
    pub parked_total: usize,
    #[serde(default)]
    pub coverage_debt: bool,
    pub metadata_only: Vec<MetadataOnly>,
    /// Full-spelling parked paths keyed by normalized spelling. The display list is
    /// derived from this set, so a truncated display entry never decides freshness.
    #[serde(skip)]
    pub(crate) parked_paths: std::collections::BTreeMap<String, String>,
    #[serde(skip)]
    pub(crate) parked_bytes: usize,
}
pub const MAX_PARKED_PATHS: usize = 4096;
pub const MAX_PARKED_BYTES: usize = 8 * MIB as usize;
impl RootStatus {
    /// Retain a failed scoped path until a later change or reconcile refreshes it.
    /// A path that cannot be retained at full spelling leaves coverage debt, which
    /// only a successful reconcile clears.
    pub fn park(&mut self, path: &std::path::Path) {
        let key = crate::path_spelling::normalized(path);
        if !self.parked_paths.contains_key(&key) {
            let spelling = crate::path_spelling::cli_path(path);
            let cost = key.len() + spelling.len();
            if self.parked_paths.len() >= MAX_PARKED_PATHS
                || self.parked_bytes + cost > MAX_PARKED_BYTES
            {
                self.coverage_debt = true;
            } else {
                self.parked_bytes += cost;
                self.parked_paths.insert(key, spelling);
            }
        }
        self.refresh_parked();
    }
    pub fn unpark(&mut self, path: &std::path::Path) {
        let key = crate::path_spelling::normalized(path);
        if let Some(spelling) = self.parked_paths.remove(&key) {
            self.parked_bytes -= key.len() + spelling.len();
            self.refresh_parked();
        }
    }
    /// Remove parked entries at or beneath `path` (a processed deletion).
    pub fn unpark_within(&mut self, path: &std::path::Path) {
        let before = self.parked_paths.len();
        let bytes = &mut self.parked_bytes;
        self.parked_paths.retain(|key, spelling| {
            let inside = crate::path_spelling::within(std::path::Path::new(key), path);
            if inside {
                *bytes -= key.len() + spelling.len();
            }
            !inside
        });
        if self.parked_paths.len() != before {
            self.refresh_parked();
        }
    }
    pub fn parked_spellings(&self) -> impl Iterator<Item = &str> {
        self.parked_paths.values().map(String::as_str)
    }
    pub fn clear_parked(&mut self) {
        self.parked_paths.clear();
        self.parked_bytes = 0;
        self.refresh_parked();
    }
    pub fn has_parked(&self) -> bool {
        !self.parked_paths.is_empty()
    }
    fn refresh_parked(&mut self) {
        self.parked.clear();
        for spelling in self.parked_paths.values() {
            if self.parked.len() >= 256 {
                break;
            }
            bounded_push(&mut self.parked, spelling.clone());
        }
        self.parked_total = self.parked_paths.len();
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MetadataOnly {
    pub path: String,
    pub size: u64,
    pub modified: String,
}
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
pub fn bounded_push(gaps: &mut Vec<String>, value: String) {
    let mut value = value;
    if value.len() > 1024 {
        let mut n = 1024;
        while !value.is_char_boundary(n) {
            n -= 1;
        }
        value.truncate(n);
    }
    if gaps.len() < 256 && !gaps.contains(&value) {
        gaps.push(value);
    }
}
#[cfg(test)]
mod parked_retention_tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn parked_paths_beyond_display_bound_keep_root_stale_until_each_is_refreshed() {
        let mut s = RootStatus::default();
        let paths: Vec<PathBuf> = (0..257)
            .map(|i| PathBuf::from(format!(concat!("X", ":/docs/failed-{i:03}.md"), i = i)))
            .collect();
        for p in &paths {
            s.park(p);
        }
        assert_eq!(s.parked_total, 257);
        assert_eq!(s.parked.len(), 256, "display stays bounded");
        assert!(!s.coverage_debt, "all 257 are retained at full spelling");
        // Refreshing the 256 displayed paths must not hide the 257th failure.
        for p in &paths[..256] {
            s.unpark(p);
        }
        assert!(s.has_parked());
        assert_eq!(s.parked_total, 1);
        assert_eq!(s.parked, vec![concat!("X", ":/docs/failed-256.md")]);
        s.unpark(&paths[256]);
        assert!(!s.has_parked());
        assert!(s.parked.is_empty());
    }

    #[test]
    fn long_parked_path_is_matched_at_full_spelling_after_display_truncation() {
        let mut s = RootStatus::default();
        let long = PathBuf::from(format!(concat!("X", ":/docs/{}.md"), "n".repeat(1150)));
        s.park(&long);
        assert_eq!(s.parked[0].len(), 1024, "display entry is truncated");
        // A different path sharing the displayed prefix does not clear it.
        let displayed = s.parked[0].clone();
        s.unpark(Path::new(&displayed));
        assert!(s.has_parked());
        // Successful refresh of the exact path clears it, case-insensitively.
        s.unpark(Path::new(&crate::path_spelling::cli_path(&long).to_uppercase()));
        assert!(!s.has_parked());
        assert!(s.parked.is_empty());
        assert_eq!(s.parked_total, 0);
    }

    #[test]
    fn processed_deletion_unparks_exact_and_descendant_entries_only() {
        let mut s = RootStatus::default();
        for p in [
            concat!("X", ":/docs/own"),
            concat!("X", ":/docs/own/a.md"),
            concat!("X", ":/docs/own/sub/b.md"),
            concat!("X", ":/docs/owner/c.md"),
            concat!("X", ":/docs/other.md"),
        ] {
            s.park(Path::new(p));
        }
        s.unpark_within(Path::new(concat!("x", ":/DOCS/own/")));
        assert_eq!(s.parked_total, 2);
        let left: Vec<_> = s.parked_spellings().collect();
        assert_eq!(left, vec![concat!("X", ":/docs/other.md"), concat!("X", ":/docs/owner/c.md")]);
        s.unpark_within(Path::new(concat!("X", ":/docs/other.md")));
        s.unpark_within(Path::new(concat!("X", ":/docs/owner/c.md")));
        assert!(!s.has_parked());
        assert_eq!(s.parked_bytes, 0);
    }

    #[test]
    fn parked_overflow_leaves_coverage_debt_instead_of_dropping_silently() {
        let mut s = RootStatus::default();
        for i in 0..MAX_PARKED_PATHS {
            s.park(Path::new(&format!(concat!("X", ":/d/{i}.md"), i = i)));
        }
        assert!(!s.coverage_debt);
        s.park(Path::new(concat!("X", ":/d/one-too-many.md")));
        assert!(s.coverage_debt, "an unretained failure must keep the root stale");
        assert_eq!(s.parked_total, MAX_PARKED_PATHS);
        s.clear_parked();
        assert_eq!(s.parked_total, 0);
        assert!(s.parked.is_empty());
    }
}
#[cfg(test)]
pub fn test_dir(name: &str) -> PathBuf {
    let base = PathBuf::from(
        std::env::var_os("WORK_SEARCH_TEST_ARTIFACTS")
            .expect("select an owned test fixture directory"),
    );
    let p = base.join(format!("{name}-{}-{}", std::process::id(), now_ms()));
    std::fs::create_dir_all(&p).unwrap();
    std::fs::canonicalize(p).unwrap()
}
