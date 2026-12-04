//! Discovery of browser installations (Chromium user-data dirs and Firefox
//! profile roots) and their profiles. Discovery only lists directories and
//! reads `profiles.ini` / the `profile.info_cache` keys of `Local State`.

use crate::profile::resolve::{json_path, load_json, load_text};
use crate::profile::types::{BrowserFamily, ProfileRef};
use serde::Serialize;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

/// A browser installation: one user-data dir or profile root.
#[derive(Debug, Clone, Serialize)]
pub struct BrowserInstall {
    /// Stable identifier (`helium`, `helium-alt`, `firefox`, `brave.flatpak`…).
    pub id: String,
    pub label: String,
    pub family: BrowserFamily,
    pub root: PathBuf,
    /// `known` (built-in path list), `scan` (found under ~/.config),
    /// `config` (extra_profile_roots) or `cli` (--user-data-dir).
    pub origin: String,
    pub profiles: Vec<ProfileRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

struct Known {
    id: &'static str,
    label: &'static str,
    family: BrowserFamily,
    rel: &'static str,
}

const fn k(
    id: &'static str,
    label: &'static str,
    family: BrowserFamily,
    rel: &'static str,
) -> Known {
    Known {
        id,
        label,
        family,
        rel,
    }
}

use BrowserFamily::{Chromium as C, Firefox as F};

/// Home-relative locations. Paths for Tor Browser and Mullvad Browser are
/// the documented/packaged layouts; they vary with how the browser was
/// installed.
const KNOWN: &[Known] = &[
    k("firefox", "Firefox", F, ".mozilla/firefox"),
    k("firefox", "Firefox (XDG)", F, ".config/mozilla/firefox"),
    k("librewolf", "LibreWolf", F, ".librewolf"),
    k(
        "librewolf",
        "LibreWolf (XDG)",
        F,
        ".config/librewolf/librewolf",
    ),
    k("waterfox", "Waterfox", F, ".waterfox"),
    k("zen", "Zen Browser", F, ".zen"),
    k("zen", "Zen Browser (XDG)", F, ".config/zen"),
    k("floorp", "Floorp", F, ".floorp"),
    k("mullvad", "Mullvad Browser", F, ".mullvad/mullvadbrowser"),
    k(
        "mullvad",
        "Mullvad Browser",
        F,
        ".local/share/mullvad-browser/Browser/TorBrowser/Data/Browser",
    ),
    k(
        "mullvad",
        "Mullvad Browser",
        F,
        ".local/share/mullvad-browser/TorBrowser/Data/Browser",
    ),
    k(
        "tor",
        "Tor Browser",
        F,
        ".local/share/torbrowser/tbb/x86_64/tor-browser/Browser/TorBrowser/Data/Browser",
    ),
    k(
        "tor",
        "Tor Browser",
        F,
        ".local/share/tor-browser/TorBrowser/Data/Browser",
    ),
    k(
        "tor",
        "Tor Browser",
        F,
        ".local/share/tor-browser/Browser/TorBrowser/Data/Browser",
    ),
    k("chromium", "Chromium", C, ".config/chromium"),
    k("chrome", "Google Chrome", C, ".config/google-chrome"),
    k(
        "chrome-beta",
        "Google Chrome Beta",
        C,
        ".config/google-chrome-beta",
    ),
    k(
        "chrome-unstable",
        "Google Chrome Dev",
        C,
        ".config/google-chrome-unstable",
    ),
    k(
        "cft",
        "Chrome for Testing",
        C,
        ".config/google-chrome-for-testing",
    ),
    k("brave", "Brave", C, ".config/BraveSoftware/Brave-Browser"),
    k("brave", "Brave", C, ".config/brave-browser"),
    k("edge", "Microsoft Edge", C, ".config/microsoft-edge"),
    k(
        "edge-beta",
        "Microsoft Edge Beta",
        C,
        ".config/microsoft-edge-beta",
    ),
    k(
        "edge-dev",
        "Microsoft Edge Dev",
        C,
        ".config/microsoft-edge-dev",
    ),
    k("vivaldi", "Vivaldi", C, ".config/vivaldi"),
    k(
        "vivaldi-snapshot",
        "Vivaldi Snapshot",
        C,
        ".config/vivaldi-snapshot",
    ),
    k("opera", "Opera", C, ".config/opera"),
    k("helium", "Helium", C, ".config/net.imput.helium"),
    k("thorium", "Thorium", C, ".config/thorium"),
];

/// (flatpak app id, browser id, label, family, path inside ~/.var/app/<app>)
const FLATPAK: &[(&str, &str, &str, BrowserFamily, &str)] = &[
    (
        "org.mozilla.firefox",
        "firefox.flatpak",
        "Firefox (Flatpak)",
        F,
        ".mozilla/firefox",
    ),
    (
        "org.mozilla.firefox",
        "firefox.flatpak",
        "Firefox (Flatpak)",
        F,
        "config/mozilla/firefox",
    ),
    (
        "io.gitlab.librewolf-community",
        "librewolf.flatpak",
        "LibreWolf (Flatpak)",
        F,
        ".librewolf",
    ),
    (
        "app.zen_browser.zen",
        "zen.flatpak",
        "Zen Browser (Flatpak)",
        F,
        ".zen",
    ),
    (
        "one.ablaze.floorp",
        "floorp.flatpak",
        "Floorp (Flatpak)",
        F,
        ".floorp",
    ),
    (
        "net.waterfox.waterfox",
        "waterfox.flatpak",
        "Waterfox (Flatpak)",
        F,
        ".waterfox",
    ),
    (
        "com.github.micahflee.torbrowser-launcher",
        "tor.flatpak",
        "Tor Browser (Flatpak launcher)",
        F,
        "data/torbrowser/tbb/x86_64/tor-browser/Browser/TorBrowser/Data/Browser",
    ),
    (
        "org.chromium.Chromium",
        "chromium.flatpak",
        "Chromium (Flatpak)",
        C,
        "config/chromium",
    ),
    (
        "io.github.ungoogled_software.ungoogled_chromium",
        "ungoogled.flatpak",
        "ungoogled-chromium (Flatpak)",
        C,
        "config/chromium",
    ),
    (
        "com.google.Chrome",
        "chrome.flatpak",
        "Chrome (Flatpak)",
        C,
        "config/google-chrome",
    ),
    (
        "com.brave.Browser",
        "brave.flatpak",
        "Brave (Flatpak)",
        C,
        "config/BraveSoftware/Brave-Browser",
    ),
    (
        "com.microsoft.Edge",
        "edge.flatpak",
        "Microsoft Edge (Flatpak)",
        C,
        "config/microsoft-edge",
    ),
    (
        "com.vivaldi.Vivaldi",
        "vivaldi.flatpak",
        "Vivaldi (Flatpak)",
        C,
        "config/vivaldi",
    ),
    (
        "net.imput.helium",
        "helium.flatpak",
        "Helium (Flatpak)",
        C,
        "config/net.imput.helium",
    ),
];

pub struct DiscoverOptions<'a> {
    pub home: PathBuf,
    pub include_flatpak: bool,
    pub extra_roots: &'a [String],
    pub cli_roots: &'a [PathBuf],
    /// Scan `~/.config` for Chromium user-data dirs not in the built-in list.
    pub scan_config: bool,
}

pub fn home_dir() -> PathBuf {
    directories::UserDirs::new()
        .map(|u| u.home_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from("/"))
}

fn expand_home(s: &str, home: &Path) -> PathBuf {
    match s.strip_prefix("~/") {
        Some(rest) => home.join(rest),
        None => PathBuf::from(s),
    }
}

fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

pub fn discover(o: &DiscoverOptions) -> Vec<BrowserInstall> {
    let mut out: Vec<BrowserInstall> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut add = |out: &mut Vec<BrowserInstall>,
                   id: &str,
                   label: &str,
                   family: BrowserFamily,
                   root: PathBuf,
                   origin: &str,
                   keep_empty: bool| {
        if !root.is_dir() {
            return;
        }
        let canon = fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
        if !seen.insert(canon) {
            return;
        }
        let mut unique = id.to_string();
        let mut n = 2;
        while out.iter().any(|b| b.id == unique) {
            unique = format!("{id}-{n}");
            n += 1;
        }
        let id = unique;
        let profiles = match family {
            BrowserFamily::Firefox => firefox_profiles(&root),
            BrowserFamily::Chromium => chromium_profiles(&root),
        };
        if profiles.is_empty() && !keep_empty {
            return;
        }
        let note = profiles.is_empty().then(|| {
            "no profile found: the browser has not been started with this directory yet, or profiles live elsewhere"
                .to_string()
        });
        let profiles = profiles
            .into_iter()
            .map(|(name, path)| ProfileRef {
                browser: label.to_string(),
                family,
                id: format!("{id}/{name}"),
                name,
                path,
                browser_id: id.clone(),
                root: root.clone(),
            })
            .collect();
        out.push(BrowserInstall {
            id,
            label: label.to_string(),
            family,
            root,
            origin: origin.into(),
            profiles,
            note,
        });
    };

    for kn in KNOWN {
        add(
            &mut out,
            kn.id,
            kn.label,
            kn.family,
            o.home.join(kn.rel),
            "known",
            kn.family == BrowserFamily::Chromium,
        );
    }
    if o.include_flatpak {
        let base = o.home.join(".var/app");
        for (app, id, label, family, rel) in FLATPAK {
            add(
                &mut out,
                id,
                label,
                *family,
                base.join(app).join(rel),
                "known",
                false,
            );
        }
    }
    if o.scan_config {
        let mut entries: Vec<PathBuf> = fs::read_dir(o.home.join(".config"))
            .map(|rd| rd.flatten().map(|e| e.path()).collect())
            .unwrap_or_default();
        entries.sort();
        for p in entries {
            // Never follow symlinked entries during the scan.
            if !fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
                continue;
            }
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let lower = name.to_ascii_lowercase();
            let helium_like = lower.starts_with("helium");
            let looks_chromium =
                p.join("Local State").is_file() && !chromium_profiles(&p).is_empty();
            if !(helium_like || looks_chromium) {
                continue;
            }
            let (id, label) = if helium_like {
                let rest = slug(name.trim_start_matches(|c: char| c.is_ascii_alphabetic()));
                let id = if rest.is_empty() {
                    "helium".to_string()
                } else {
                    format!("helium-{rest}")
                };
                (id, format!("Helium ({name})"))
            } else {
                (slug(&name), format!("Chromium-based ({name})"))
            };
            add(
                &mut out,
                &id,
                &label,
                BrowserFamily::Chromium,
                p,
                "scan",
                helium_like,
            );
        }
    }
    let custom: Vec<(PathBuf, &str)> = o
        .extra_roots
        .iter()
        .map(|r| (expand_home(r, &o.home), "config"))
        .chain(o.cli_roots.iter().map(|p| (p.clone(), "cli")))
        .collect();
    for (p, origin) in custom {
        // A profile directory itself was given: use its parent.
        let p = if p.join("Preferences").is_file() {
            p.parent().map(Path::to_path_buf).unwrap_or(p)
        } else {
            p
        };
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "custom".into());
        let firefox = p.join("profiles.ini").is_file() || !firefox_profiles(&p).is_empty();
        let (family, label) = if firefox {
            (BrowserFamily::Firefox, format!("Firefox-based ({name})"))
        } else {
            (BrowserFamily::Chromium, format!("Chromium-based ({name})"))
        };
        add(
            &mut out,
            &format!("custom-{}", slug(&name)),
            &label,
            family,
            p,
            origin,
            true,
        );
    }
    out
}

/// Firefox profiles from profiles.ini, else subdirectories holding prefs.js.
fn firefox_profiles(root: &Path) -> Vec<(String, PathBuf)> {
    let paths = match load_text(&root.join("profiles.ini"), "profiles.ini").0 {
        Some(content) => parse_firefox_profiles_ini(&content, root),
        None => {
            let mut v: Vec<PathBuf> = fs::read_dir(root)
                .map(|rd| {
                    rd.flatten()
                        .map(|e| e.path())
                        .filter(|p| {
                            p.is_dir()
                                && (p.join("prefs.js").exists() || p.join("user.js").exists())
                        })
                        .collect()
                })
                .unwrap_or_default();
            v.sort();
            v
        }
    };
    paths
        .into_iter()
        .map(|p| {
            (
                p.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("default")
                    .to_string(),
                p,
            )
        })
        .collect()
}

/// Parse profiles.ini Path= entries.
pub fn parse_firefox_profiles_ini(content: &str, root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut is_relative = true;
    let mut path_val: Option<String> = None;
    let flush = |is_relative: bool, path_val: &mut Option<String>, out: &mut Vec<PathBuf>| {
        if let Some(p) = path_val.take() {
            let full = if is_relative {
                root.join(&p)
            } else {
                PathBuf::from(&p)
            };
            if full.is_dir() && !out.contains(&full) {
                out.push(full);
            }
        }
    };
    for line in content.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            flush(is_relative, &mut path_val, &mut out);
            is_relative = true;
            continue;
        }
        if let Some(v) = line.strip_prefix("IsRelative=") {
            is_relative = v.trim() != "0";
        } else if let Some(v) = line.strip_prefix("Path=") {
            path_val = Some(v.trim().to_string());
        }
    }
    flush(is_relative, &mut path_val, &mut out);
    out
}

/// Chromium profiles: `Default`, `Profile N` and any directory named in
/// `Local State` → `profile.info_cache` (only its keys are read), when it
/// holds a `Preferences` file.
fn chromium_profiles(root: &Path) -> Vec<(String, PathBuf)> {
    let mut names: Vec<String> = vec!["Default".into()];
    if let Ok(rd) = fs::read_dir(root) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if n.starts_with("Profile ") {
                names.push(n);
            }
        }
    }
    if let (Some(ls), _) = load_json(&root.join("Local State"), "Local State") {
        if let Some(cache) = json_path(&ls, "profile.info_cache").and_then(|v| v.as_object()) {
            names.extend(cache.keys().cloned());
        }
    }
    names.sort();
    names.dedup();
    names
        .into_iter()
        .filter(|n| !n.contains('/') && n != ".." && n != "System Profile" && n != "Guest Profile")
        .map(|n| (n.clone(), root.join(n)))
        .filter(|(_, p)| p.join("Preferences").is_file())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn parse_profiles_ini() {
        let dir = TempDir::new().unwrap();
        let prof = dir.path().join("abcd.default");
        fs::create_dir_all(&prof).unwrap();
        let ini = "[Profile0]\nName=default\nIsRelative=1\nPath=abcd.default\n";
        let paths = parse_firefox_profiles_ini(ini, dir.path());
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0], prof);
    }

    fn chromium_profile(root: &Path, name: &str) {
        fs::create_dir_all(root.join(name)).unwrap();
        fs::write(root.join(name).join("Preferences"), "{}").unwrap();
    }

    fn opts<'a>(home: &Path, extra: &'a [String], cli: &'a [PathBuf]) -> DiscoverOptions<'a> {
        DiscoverOptions {
            home: home.to_path_buf(),
            include_flatpak: true,
            extra_roots: extra,
            cli_roots: cli,
            scan_config: true,
        }
    }

    #[test]
    fn discovers_derivatives_and_helium_user_data_dirs() {
        let h = TempDir::new().unwrap();
        let home = h.path();
        chromium_profile(&home.join(".config/net.imput.helium"), "Default");
        // helium-work: a separate user-data dir with a profile.
        let wk = home.join(".config/helium-work");
        chromium_profile(&wk, "Default");
        fs::write(
            wk.join("Local State"),
            r#"{"profile":{"info_cache":{"Default":{},"Work":{}}}}"#,
        )
        .unwrap();
        chromium_profile(&wk, "Work");
        // helium-alt: created but never started.
        fs::create_dir_all(home.join(".config/helium-alt")).unwrap();
        fs::write(home.join(".config/helium-alt/proxy.pac"), "x").unwrap();
        // Electron-style app: Local State but no profile dir.
        let el = home.join(".config/SomeApp");
        fs::create_dir_all(&el).unwrap();
        fs::write(el.join("Local State"), "{}").unwrap();
        fs::write(el.join("Preferences"), "{}").unwrap();
        // Unknown Chromium fork found by scanning.
        let fork = home.join(".config/my-fork");
        chromium_profile(&fork, "Profile 1");
        fs::write(fork.join("Local State"), "{}").unwrap();
        // Brave's real layout and Chrome for Testing.
        chromium_profile(&home.join(".config/BraveSoftware/Brave-Browser"), "Default");
        fs::create_dir_all(home.join(".config/google-chrome-for-testing/Crash Reports")).unwrap();
        // LibreWolf and Tor Browser (no profiles.ini).
        let lw = home.join(".librewolf");
        fs::create_dir_all(lw.join("x.default")).unwrap();
        fs::write(lw.join("profiles.ini"), "[Profile0]\nPath=x.default\n").unwrap();
        let tor = home.join(".local/share/tor-browser/TorBrowser/Data/Browser/profile.default");
        fs::create_dir_all(&tor).unwrap();
        fs::write(tor.join("prefs.js"), "").unwrap();

        let b = discover(&opts(home, &[], &[]));
        let ids: Vec<&str> = b.iter().map(|b| b.id.as_str()).collect();
        for want in [
            "helium",
            "helium-work",
            "helium-alt",
            "my-fork",
            "brave",
            "cft",
            "librewolf",
            "tor",
        ] {
            assert!(ids.contains(&want), "{want} missing from {ids:?}");
        }
        assert!(!ids.iter().any(|i| i.contains("someapp")));
        let work = b.iter().find(|b| b.id == "helium-work").unwrap();
        assert_eq!(work.profiles.len(), 2);
        assert_eq!(work.profiles[1].id, "helium-work/Work");
        assert_eq!(work.origin, "scan");
        let t = b.iter().find(|b| b.id == "helium-alt").unwrap();
        assert!(t.profiles.is_empty() && t.note.is_some());
        let cft = b.iter().find(|b| b.id == "cft").unwrap();
        assert!(cft.profiles.is_empty());
    }

    #[test]
    fn custom_roots_and_dedup() {
        let h = TempDir::new().unwrap();
        let custom = h.path().join("elsewhere/udd");
        chromium_profile(&custom, "Default");
        let ff = h.path().join("ffroot");
        fs::create_dir_all(ff.join("p1")).unwrap();
        fs::write(ff.join("p1/prefs.js"), "").unwrap();
        let extra = vec![ff.display().to_string()];
        let cli = vec![custom.join("Default"), custom.clone()];
        let b = discover(&opts(h.path(), &extra, &cli));
        assert_eq!(b.len(), 2, "{b:?}");
        assert_eq!(b[0].family, BrowserFamily::Firefox);
        assert_eq!(b[1].id, "custom-udd");
        assert_eq!(b[1].origin, "cli");
    }
}
