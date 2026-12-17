//! Forward-slash Windows path spelling for child tools and policy comparison.
use std::path::Path;

// Normalize verbatim Windows paths for child arguments and comparisons.
pub fn cli_path(path: &Path) -> String {
    let s = path.to_string_lossy().replace('\\', "/");
    if let Some(rest) = s.strip_prefix("//?/UNC/") {
        format!("//{rest}")
    } else {
        s.strip_prefix("//?/").unwrap_or(&s).to_owned()
    }
}

pub fn normalized(path: &Path) -> String {
    cli_path(path).to_lowercase()
}
pub fn secret(path: &Path) -> bool {
    normalized(path).split('/').any(|c| {
        c.contains("secret")
            || c.contains("token")
            || c.starts_with(".env")
            || c.ends_with(".pem")
            || c.ends_with(".key")
            || [
                "oulipoly_keys",
                "credentials",
                "credential",
                "credential-store",
                ".ssh",
                ".aws",
                ".azure",
                ".gnupg",
                "keychain",
                "vault",
            ]
            .contains(&c)
    })
}
pub fn excluded(path: &Path) -> bool {
    normalized(path).split('/').any(|c| {
        [
            ".git",
            "node_modules",
            "target",
            "build",
            "dist",
            "vendor",
            ".venv",
            "venv",
            "__pycache__",
            "media",
            "captures",
            "capture",
            "archive",
            "archives",
            "dependencies",
            ".work-search",
            "fixtures",
            "views",
        ]
        .contains(&c)
            || c.starts_with(".claude")
            || c.starts_with(".codex")
            || c.starts_with("late-view")
            || c.starts_with("late-relevant")
            || c.starts_with("index-projection")
            || c.contains("ledger-view")
            || c.starts_with("intake.")
    })
}
pub fn eligible(path: &Path) -> bool {
    !excluded(path)
        && !secret(path)
        && matches!(
            path.extension()
                .and_then(|v| v.to_str())
                .map(str::to_lowercase)
                .as_deref(),
            Some("md" | "txt" | "text")
        )
}
/// True when any component has the 8.3 short-name form (`NAME~N.EXT`). Windows may
/// report either spelling in change notifications, and a short spelling of a
/// deleted file can no longer be resolved to its long name.
pub fn short_name_spelling(path: &Path) -> bool {
    normalized(path).split('/').any(|c| {
        let (base, ext) = c.rsplit_once('.').unwrap_or((c, ""));
        base.len() <= 8
            && ext.len() <= 3
            && base.rfind('~').is_some_and(|i| {
                i > 0 && i + 1 < base.len() && base[i + 1..].bytes().all(|b| b.is_ascii_digit())
            })
    })
}
/// The long spelling of a path written with 8.3 short components. Each component is
/// expanded to the name of its own directory entry; links are not followed, so a
/// short-spelled junction or symlink keeps its own location rather than its target's.
/// `None` when the entry cannot be resolved, for example because it no longer exists.
#[cfg(windows)]
pub fn expand_short(path: &Path) -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    #[link(name = "kernel32")]
    extern "system" {
        fn GetLongPathNameW(short: *const u16, long: *mut u16, len: u32) -> u32;
    }
    let spelled = path.to_str()?.replace('/', "\\");
    let bytes = spelled.as_bytes();
    // Drive paths take the verbatim prefix so long paths are not limited to MAX_PATH.
    let spelled = if bytes.len() > 2 && bytes[0].is_ascii_alphabetic() && &bytes[1..3] == b":\\" {
        format!("\\\\?\\{spelled}")
    } else {
        spelled
    };
    let wide: Vec<u16> = std::ffi::OsStr::new(&spelled).encode_wide().chain(Some(0)).collect();
    let mut buf = vec![0u16; 32768];
    let n = unsafe { GetLongPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return None;
    }
    Some(std::path::PathBuf::from(std::ffi::OsString::from_wide(&buf[..n])))
}
#[cfg(not(windows))]
pub fn expand_short(_: &Path) -> Option<std::path::PathBuf> {
    None
}
/// File names whose change can alter a ledger projection (instance, ledger and its
/// journal/index companions, including their short spellings).
pub fn ledger_named(path: &Path) -> bool {
    path.file_name().is_some_and(|n| {
        let n = n.to_string_lossy().to_ascii_lowercase();
        n == "instance.json"
            || n == "ledger.json"
            || n.ends_with(".journal.jsonl")
            || n.ends_with(".index.json")
            || n.starts_with("instan~")
            || n.starts_with("ledger~")
    })
}
pub fn within(path: &Path, root: &Path) -> bool {
    let p = normalized(path);
    let r = normalized(root);
    let r_trim = r.trim_end_matches('/');
    p == r || p == r_trim || p.starts_with(&format!("{r_trim}/"))
}

#[cfg(test)]
mod exclusion_spelling_within_tests {
    use super::*;

    #[test]
    fn within_handles_trailing_separators_volume_roots_unc_and_keeps_prefix_boundary() {
        assert!(within(Path::new(concat!("X", ":/docs/own/a.md")), Path::new(concat!("X", ":/docs/own/"))));
        assert!(within(Path::new(concat!("X", ":/docs/own")), Path::new(concat!("X", ":/docs/own/"))));
        assert!(within(Path::new(concat!("X", ":/x/a.md")), Path::new(concat!("X", ":/"))));
        assert!(within(Path::new(concat!("x", ":/x/a.md")), Path::new(concat!("X", ":\\"))));
        assert!(within(
            Path::new("//host/share/sub/a.md"),
            Path::new("//host/share/")
        ));
        assert!(within(
            Path::new(concat!(r"\\?", r"\UNC\host\share\sub\a.md")),
            Path::new("//host/share/")
        ));
        assert!(!within(Path::new(concat!("X", ":/docs/owner")), Path::new(concat!("X", ":/docs/own"))));
        assert!(!within(Path::new(concat!("X", ":/docs/owner/a.md")), Path::new(concat!("X", ":/docs/own/"))));
    }

    #[test]
    fn short_name_spelling_and_ledger_names_are_lexical() {
        for p in [concat!("X", ":/docs/LONGFI~1.MD"), concat!("X", ":/MEETIN~1/notes.md"), concat!("x", ":/docs/ab~12")] {
            assert!(short_name_spelling(Path::new(p)), "{p}");
        }
        for p in [concat!("X", ":/docs/long~name.md"), concat!("X", ":/docs/~1.md"), concat!("X", ":/docs/notes~.md"), concat!("X", ":/docs/a.md"), concat!("X", ":/docs/verylongname~1.md")] {
            assert!(!short_name_spelling(Path::new(p)), "{p}");
        }
        for p in [concat!("X", ":/a/instance.json"), concat!("X", ":/a/LEDGER.JSON"), concat!("X", ":/a/ledger.journal.jsonl"), concat!("X", ":/a/ledger.index.json"), concat!("X", ":/a/INSTAN~1.JSO")] {
            assert!(ledger_named(Path::new(p)), "{p}");
        }
        for p in [concat!("X", ":/a/notes.swp"), concat!("X", ":/a/notes.md"), concat!("X", ":/a/accounts")] {
            assert!(!ledger_named(Path::new(p)), "{p}");
        }
    }
}
