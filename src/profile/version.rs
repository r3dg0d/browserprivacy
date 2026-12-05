//! Browser version detection from files the browser writes itself.

use super::resolve::load_text;
use super::types::VersionInfo;
use std::path::Path;

fn major(v: &str) -> Option<u32> {
    v.trim()
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .and_then(|m| m.parse().ok())
}

/// Chromium: `<user-data>/Last Version`, else `extensions.last_chrome_version`
/// from Preferences (passed in by the caller).
pub fn chromium(user_data: &Path, prefs_version: Option<String>) -> VersionInfo {
    if let (Some(t), _) = load_text(&user_data.join("Last Version"), "Last Version") {
        let v = t.trim().to_string();
        if major(&v).is_some() {
            return VersionInfo {
                engine_major: major(&v),
                version: Some(v),
                source: Some("Last Version".into()),
                unavailable: None,
            };
        }
    }
    if let Some(v) = prefs_version.filter(|v| major(v).is_some()) {
        return VersionInfo {
            engine_major: major(&v),
            version: Some(v),
            source: Some("Preferences (extensions.last_chrome_version)".into()),
            unavailable: None,
        };
    }
    VersionInfo {
        unavailable: Some("neither 'Last Version' nor a version in Preferences was found".into()),
        ..Default::default()
    }
}

fn ini_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|l| {
        l.trim()
            .strip_prefix(key)
            .and_then(|r| r.strip_prefix('='))
            .map(str::trim)
    })
}

/// Firefox family: `compatibility.ini` `LastVersion` is the application
/// version (a fork may use its own numbering); the Gecko version comes from
/// `platform.ini` `Milestone` in `LastPlatformDir` when readable, else from
/// `LastVersion`.
pub fn firefox(profile: &Path) -> (VersionInfo, Option<String>) {
    let (text, _) = load_text(&profile.join("compatibility.ini"), "compatibility.ini");
    let Some(text) = text else {
        return (
            VersionInfo {
                unavailable: Some("compatibility.ini not found or unreadable".into()),
                ..Default::default()
            },
            None,
        );
    };
    let app = ini_value(&text, "LastVersion").map(|v| v.split('_').next().unwrap_or(v).to_string());
    let mut info = VersionInfo {
        version: app.clone(),
        engine_major: None,
        source: Some("compatibility.ini".into()),
        unavailable: None,
    };
    if let Some(dir) = ini_value(&text, "LastPlatformDir") {
        if let (Some(p), _) = load_text(&Path::new(dir).join("platform.ini"), "platform.ini") {
            if let Some(m) = ini_value(&p, "Milestone").and_then(major) {
                info.engine_major = Some(m);
                info.source = Some("compatibility.ini, platform.ini".into());
            }
        }
    }
    if info.engine_major.is_none() {
        // Firefox and its ESR-based forks (Tor/Mullvad Browser, LibreWolf)
        // use the Gecko version as their application version. Forks with
        // their own numbering (e.g. 1.x) are not mistaken for Gecko 1.
        info.engine_major = app.as_deref().and_then(major).filter(|m| *m >= 50);
    }
    if info.version.is_none() {
        info.unavailable = Some("compatibility.ini has no LastVersion".into());
    }
    (info, Some(text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn chromium_last_version_and_fallback() {
        let d = TempDir::new().unwrap();
        let v = chromium(d.path(), Some("120.0.1.2".into()));
        assert_eq!(v.engine_major, Some(120));
        fs::write(d.path().join("Last Version"), "131.0.6778.85\n").unwrap();
        let v = chromium(d.path(), None);
        assert_eq!(v.version.as_deref(), Some("131.0.6778.85"));
        assert_eq!(v.engine_major, Some(131));
        let e = TempDir::new().unwrap();
        assert!(chromium(e.path(), None).unavailable.is_some());
    }

    #[test]
    fn firefox_versions() {
        let d = TempDir::new().unwrap();
        fs::write(
            d.path().join("compatibility.ini"),
            "[Compatibility]\nLastVersion=115.9.1_20240101/20240101\n",
        )
        .unwrap();
        let (v, _) = firefox(d.path());
        assert_eq!(v.version.as_deref(), Some("115.9.1"));
        assert_eq!(v.engine_major, Some(115));

        let plat = TempDir::new().unwrap();
        fs::write(
            plat.path().join("platform.ini"),
            "[Build]\nMilestone=128.3.0\n",
        )
        .unwrap();
        fs::write(
            d.path().join("compatibility.ini"),
            format!(
                "[Compatibility]\nLastVersion=1.0.1_2024/2024\nLastPlatformDir={}\n",
                plat.path().display()
            ),
        )
        .unwrap();
        let (v, _) = firefox(d.path());
        assert_eq!(v.version.as_deref(), Some("1.0.1"));
        assert_eq!(v.engine_major, Some(128));
    }
}
