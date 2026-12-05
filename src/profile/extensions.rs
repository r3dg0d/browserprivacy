//! Extension inventory and permission analysis.
//!
//! Sources: Chromium `Preferences` → `extensions.settings` (granted
//! permissions and, for most extensions, the manifest) and
//! `<profile>/Extensions/<id>/<version>/manifest.json`; Firefox
//! `extensions.json`. Only manifests and locale message files are read.
//! Extension storage (Local Extension Settings, IndexedDB, storage.js…) is
//! never opened.

use super::resolve::{json_path, load_json};
use super::types::{ExtensionInfo, ExtensionRisk, ExtensionSummary, HostAccess};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// API permissions that expose browsing data, traffic or the system.
pub const SENSITIVE: &[&str] = &[
    "bookmarks",
    "browsingData",
    "clipboardRead",
    "contentSettings",
    "cookies",
    "debugger",
    "declarativeNetRequestFeedback",
    "desktopCapture",
    "dns",
    "downloads",
    "geolocation",
    "history",
    "identity",
    "management",
    "nativeMessaging",
    "pageCapture",
    "privacy",
    "proxy",
    "scripting",
    "sessions",
    "tabCapture",
    "tabs",
    "topSites",
    "userScripts",
    "webNavigation",
    "webRequest",
    "webRequestBlocking",
];

/// Host patterns that match every site.
pub fn is_broad(pattern: &str) -> bool {
    if pattern == "<all_urls>" {
        return true;
    }
    let Some((scheme, rest)) = pattern.split_once("://") else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or("");
    (host == "*" || host.is_empty() && scheme == "file")
        && matches!(scheme, "*" | "http" | "https" | "file" | "ws" | "wss")
}

fn is_host_pattern(p: &str) -> bool {
    p == "<all_urls>" || p.contains("://")
}

/// Fill the permission-derived fields of `e` from API permissions and host patterns.
pub fn analyze(e: &mut ExtensionInfo, api: Vec<String>, hosts: Vec<String>, show_sites: bool) {
    let api: BTreeSet<String> = api.into_iter().filter(|p| !is_host_pattern(p)).collect();
    let hosts: BTreeSet<String> = hosts.into_iter().collect();
    e.sensitive_permissions = api
        .iter()
        .filter(|p| SENSITIVE.contains(&p.as_str()))
        .cloned()
        .collect();
    e.permissions = api.into_iter().collect();
    e.broad_host_patterns = hosts.iter().filter(|h| is_broad(h)).cloned().collect();
    e.host_permission_count = hosts.len();
    e.host_access = if !e.broad_host_patterns.is_empty() {
        HostAccess::AllSites
    } else if hosts.len() >= 10 {
        HostAccess::ManySites
    } else if !hosts.is_empty() {
        HostAccess::SpecificSites
    } else {
        HostAccess::None
    };
    e.host_patterns = show_sites.then(|| hosts.into_iter().collect());

    let mut reasons = Vec::new();
    let all = e.host_access == HostAccess::AllSites;
    if all {
        reasons.push("can read and change data on all sites".to_string());
    } else if e.host_access == HostAccess::ManySites {
        reasons.push(format!(
            "can read and change data on {} host patterns",
            e.host_permission_count
        ));
    }
    if !e.sensitive_permissions.is_empty() {
        reasons.push(format!(
            "sensitive permissions: {}",
            e.sensitive_permissions.join(", ")
        ));
    }
    let has = |p: &str| e.sensitive_permissions.iter().any(|s| s == p);
    e.risk = if has("debugger") || (all && !e.sensitive_permissions.is_empty()) {
        ExtensionRisk::High
    } else if all || e.host_access == HostAccess::ManySites || !e.sensitive_permissions.is_empty() {
        ExtensionRisk::Medium
    } else {
        ExtensionRisk::Low
    };
    e.risk_reasons = reasons;
}

fn strings(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| match x {
                Value::String(s) => Some(s.clone()),
                // e.g. {"socket": [...]} or {"fileSystem": [...]}
                Value::Object(o) => o.keys().next().cloned(),
                _ => None,
            })
            .collect(),
        _ => vec![],
    }
}

fn chromium_source(location: Option<i64>, from_webstore: bool) -> &'static str {
    match location {
        Some(1) if from_webstore => "store",
        Some(1) => "user",
        Some(2) | Some(3) | Some(6) => "sideloaded",
        Some(4) | Some(8) => "unpacked",
        Some(5) | Some(10) => "component",
        Some(7) | Some(9) => "policy",
        _ => "unknown",
    }
}

/// Directory of the installed version of an extension inside the profile.
fn chromium_ext_dir(profile: &Path, id: &str, version: Option<&str>) -> Option<PathBuf> {
    if id.contains('/') || id.contains("..") {
        return None;
    }
    let base = profile.join("Extensions").join(id);
    if let Some(v) = version {
        let p = base.join(format!("{v}_0"));
        if p.join("manifest.json").is_file() {
            return Some(p);
        }
    }
    let mut dirs: Vec<PathBuf> = fs::read_dir(&base)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.join("manifest.json").is_file())
        .collect();
    dirs.sort();
    dirs.pop()
}

/// Resolve `__MSG_name__` from `_locales/<default_locale>/messages.json`.
fn localize(name: &str, manifest: &Value, dir: Option<&Path>) -> String {
    let Some(key) = name
        .strip_prefix("__MSG_")
        .and_then(|r| r.strip_suffix("__"))
    else {
        return name.to_string();
    };
    let (Some(dir), Some(loc)) = (dir, manifest.get("default_locale").and_then(Value::as_str))
    else {
        return name.to_string();
    };
    if loc.contains('/') || loc.contains("..") {
        return name.to_string();
    }
    let (msgs, _) = load_json(&dir.join("_locales").join(loc).join("messages.json"), "");
    msgs.and_then(|m| {
        m.as_object()?.iter().find_map(|(k, v)| {
            k.eq_ignore_ascii_case(key)
                .then(|| v.get("message")?.as_str().map(str::to_string))
                .flatten()
        })
    })
    .unwrap_or_else(|| name.to_string())
}

pub fn read_chromium(
    profile: &Path,
    prefs: Option<&Value>,
    show_sites: bool,
) -> Vec<ExtensionInfo> {
    let mut out = Vec::new();
    let settings = prefs
        .and_then(|p| json_path(p, "extensions.settings"))
        .and_then(Value::as_object);
    let mut seen = BTreeSet::new();
    if let Some(settings) = settings {
        for (id, meta) in settings {
            let empty = meta.as_object().map_or(true, |o| o.is_empty());
            let pref_manifest = meta.get("manifest").filter(|m| m.is_object());
            let version_hint = pref_manifest
                .and_then(|m| m.get("version"))
                .and_then(Value::as_str);
            let dir = chromium_ext_dir(profile, id, version_hint);
            // Empty stubs with nothing installed are leftovers, not extensions.
            if empty && dir.is_none() {
                continue;
            }
            seen.insert(id.clone());
            let disk_manifest = dir
                .as_ref()
                .and_then(|d| load_json(&d.join("manifest.json"), "manifest.json").0);
            let manifest = pref_manifest.cloned().or(disk_manifest);
            out.push(chromium_entry(
                id,
                meta,
                manifest.as_ref(),
                dir.as_deref(),
                show_sites,
            ));
        }
    }
    // Installed on disk but not listed in Preferences.
    if let Ok(rd) = fs::read_dir(profile.join("Extensions")) {
        for ent in rd.flatten() {
            let id = ent.file_name().to_string_lossy().to_string();
            if seen.contains(&id) || !ent.file_type().is_ok_and(|t| t.is_dir()) || id == "Temp" {
                continue;
            }
            let dir = chromium_ext_dir(profile, &id, None);
            let manifest = dir
                .as_ref()
                .and_then(|d| load_json(&d.join("manifest.json"), "manifest.json").0);
            out.push(chromium_entry(
                &id,
                &Value::Null,
                manifest.as_ref(),
                dir.as_deref(),
                show_sites,
            ));
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

fn chromium_entry(
    id: &str,
    meta: &Value,
    manifest: Option<&Value>,
    dir: Option<&Path>,
    show_sites: bool,
) -> ExtensionInfo {
    let location = meta.get("location").and_then(Value::as_i64);
    let from_webstore = meta
        .get("from_webstore")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let source = chromium_source(location, from_webstore);
    let is_theme = manifest.is_some_and(|m| m.get("theme").is_some());
    let mut e = ExtensionInfo {
        id: id.to_string(),
        name: manifest
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .map(|n| localize(n, manifest.unwrap_or(&Value::Null), dir)),
        version: manifest
            .and_then(|m| m.get("version"))
            .and_then(Value::as_str)
            .map(str::to_string),
        // `state` is absent in newer versions; disable reasons are authoritative there.
        enabled: meta
            .get("state")
            .and_then(Value::as_u64)
            .map(|s| s == 1)
            .or_else(|| {
                meta.get("disable_reasons")
                    .map(|r| r.as_u64() == Some(0) || r.as_array().is_some_and(|a| a.is_empty()))
            })
            .or_else(|| meta.is_object().then_some(true)),
        kind: if source == "component" {
            "component"
        } else if is_theme {
            "theme"
        } else {
            "extension"
        }
        .into(),
        install_source: source.into(),
        manifest_version: manifest
            .and_then(|m| m.get("manifest_version"))
            .and_then(Value::as_u64),
        ..Default::default()
    };
    if let Some(active) = meta.get("active_permissions").filter(|a| a.is_object()) {
        let mut api = strings(active.get("api"));
        api.extend(strings(active.get("manifest_permissions")));
        let mut hosts = strings(active.get("explicit_host"));
        hosts.extend(strings(active.get("scriptable_host")));
        analyze(&mut e, api, hosts, show_sites);
        e.permissions_source = "granted".into();
    } else if let Some(m) = manifest {
        let perms = strings(m.get("permissions"));
        let mut hosts: Vec<String> = perms
            .iter()
            .filter(|p| is_host_pattern(p))
            .cloned()
            .collect();
        hosts.extend(strings(m.get("host_permissions")));
        if let Some(cs) = m.get("content_scripts").and_then(Value::as_array) {
            for c in cs {
                hosts.extend(strings(c.get("matches")));
            }
        }
        analyze(&mut e, perms, hosts, show_sites);
        e.permissions_source = "manifest".into();
    } else {
        e.permissions_source = "unavailable".into();
        e.host_access = HostAccess::Unknown;
        e.risk = ExtensionRisk::Unknown;
    }
    e
}

pub fn read_firefox(profile: &Path, show_sites: bool) -> (Vec<ExtensionInfo>, Option<String>) {
    let (v, status) = load_json(&profile.join("extensions.json"), "extensions.json");
    let Some(v) = v else {
        return (vec![], Some(status.reason()));
    };
    let mut out = Vec::new();
    for a in v
        .get("addons")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        let Some(id) = a
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let location = a.get("location").and_then(Value::as_str).unwrap_or("");
        let policy = a
            .get("installTelemetryInfo")
            .and_then(|t| t.get("source"))
            .and_then(Value::as_str)
            == Some("enterprise-policy");
        let source = if policy {
            "policy"
        } else {
            match location {
                "app-profile" => "user",
                "app-builtin"
                | "app-builtin-addons"
                | "app-system-defaults"
                | "app-system-addons" => "component",
                "app-system-share" | "app-system-local" | "app-system-user" => "sideloaded",
                "app-global" => "system",
                "app-temporary" | "temporary-addon" => "unpacked",
                _ => "unknown",
            }
        };
        let typ = a.get("type").and_then(Value::as_str).unwrap_or("extension");
        let mut e = ExtensionInfo {
            id: id.to_string(),
            name: a
                .get("defaultLocale")
                .and_then(|d| d.get("name"))
                .and_then(Value::as_str)
                .or_else(|| a.get("name").and_then(Value::as_str))
                .map(str::to_string),
            version: a.get("version").and_then(Value::as_str).map(str::to_string),
            enabled: a.get("active").and_then(Value::as_bool),
            kind: if source == "component" {
                "component"
            } else {
                match typ {
                    "extension" => "extension",
                    "theme" => "theme",
                    _ => "other",
                }
            }
            .into(),
            install_source: source.into(),
            manifest_version: a.get("manifestVersion").and_then(Value::as_u64),
            ..Default::default()
        };
        match a.get("userPermissions").filter(|p| p.is_object()) {
            Some(p) => {
                analyze(
                    &mut e,
                    strings(p.get("permissions")),
                    strings(p.get("origins")),
                    show_sites,
                );
                e.permissions_source = "granted".into();
            }
            None if typ != "extension" => {
                analyze(&mut e, vec![], vec![], show_sites);
                e.permissions_source = "manifest".into();
            }
            None => {
                e.permissions_source = "unavailable".into();
                e.host_access = HostAccess::Unknown;
                e.risk = ExtensionRisk::Unknown;
            }
        }
        out.push(e);
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    (out, None)
}

pub fn summarize(exts: &[ExtensionInfo]) -> ExtensionSummary {
    let user: Vec<&ExtensionInfo> = exts.iter().filter(|e| e.kind != "component").collect();
    ExtensionSummary {
        installed: user.len(),
        enabled: user.iter().filter(|e| e.enabled == Some(true)).count(),
        all_sites: user
            .iter()
            .filter(|e| e.host_access == HostAccess::AllSites)
            .count(),
        high_risk: user
            .iter()
            .filter(|e| e.risk == ExtensionRisk::High)
            .count(),
        medium_risk: user
            .iter()
            .filter(|e| e.risk == ExtensionRisk::Medium)
            .count(),
        policy_installed: user.iter().filter(|e| e.install_source == "policy").count(),
        unpacked_or_sideloaded: user
            .iter()
            .filter(|e| matches!(e.install_source.as_str(), "unpacked" | "sideloaded"))
            .count(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    #[test]
    fn broad_patterns() {
        for p in [
            "<all_urls>",
            "*://*/*",
            "https://*/*",
            "http://*/",
            "file:///*",
        ] {
            assert!(is_broad(p), "{p}");
        }
        for p in ["https://*.example.com/*", "https://example.org/*", "tabs"] {
            assert!(!is_broad(p), "{p}");
        }
    }

    #[test]
    fn risk_levels_and_redaction() {
        let mut e = ExtensionInfo::default();
        analyze(
            &mut e,
            vec!["cookies".into(), "storage".into()],
            vec!["<all_urls>".into(), "https://bank.example/*".into()],
            false,
        );
        assert_eq!(e.risk, ExtensionRisk::High);
        assert_eq!(e.host_access, HostAccess::AllSites);
        assert_eq!(e.sensitive_permissions, vec!["cookies"]);
        assert!(e.host_patterns.is_none());
        assert!(!serde_json::to_string(&e).unwrap().contains("bank.example"));

        let mut e = ExtensionInfo::default();
        analyze(
            &mut e,
            vec!["storage".into()],
            vec!["https://a.example/*".into()],
            true,
        );
        assert_eq!(e.risk, ExtensionRisk::Low);
        assert_eq!(e.host_access, HostAccess::SpecificSites);
        assert_eq!(e.host_patterns.as_ref().unwrap().len(), 1);
    }

    #[test]
    fn chromium_granted_and_manifest_on_disk() {
        let d = TempDir::new().unwrap();
        let ext = d.path().join("Extensions/bbbb/2.0_0");
        fs::create_dir_all(ext.join("_locales/en")).unwrap();
        fs::write(
            ext.join("manifest.json"),
            r#"{"name":"__MSG_appName__","version":"2.0","default_locale":"en","manifest_version":3,
               "permissions":["storage","tabs"],"host_permissions":["https://*/*"]}"#,
        )
        .unwrap();
        fs::write(
            ext.join("_locales/en/messages.json"),
            r#"{"appname":{"message":"Disk Ext"}}"#,
        )
        .unwrap();
        let prefs = json!({"extensions":{"settings":{
            "aaaa":{"location":1,"from_webstore":true,"state":1,
                "manifest":{"name":"Granted","version":"1.0","manifest_version":2},
                "active_permissions":{"api":["webRequest","storage"],"explicit_host":["<all_urls>"],"scriptable_host":[]}},
            "stub":{},
            "cccc":{"location":5,"manifest":{"name":"Comp","version":"1"}}
        }}});
        let v = read_chromium(d.path(), Some(&prefs), false);
        assert_eq!(v.len(), 3, "stub skipped, disk-only ext included");
        let a = v.iter().find(|e| e.id == "aaaa").unwrap();
        assert_eq!(a.permissions_source, "granted");
        assert_eq!(a.risk, ExtensionRisk::High);
        assert_eq!(a.install_source, "store");
        let b = v.iter().find(|e| e.id == "bbbb").unwrap();
        assert_eq!(b.name.as_deref(), Some("Disk Ext"));
        assert_eq!(b.permissions_source, "manifest");
        assert_eq!(b.host_access, HostAccess::AllSites);
        let s = summarize(&v);
        assert_eq!(s.installed, 2, "component excluded");
        assert_eq!(s.all_sites, 2);
    }

    #[test]
    fn firefox_extensions() {
        let d = TempDir::new().unwrap();
        fs::write(
            d.path().join("extensions.json"),
            r#"{"addons":[
              {"id":"a@x","type":"extension","location":"app-profile","active":true,"version":"1",
               "defaultLocale":{"name":"Blocker"},
               "userPermissions":{"permissions":["webRequest","webRequestBlocking","storage"],"origins":["<all_urls>"]}},
              {"id":"b@x","type":"extension","location":"app-builtin","active":true,
               "userPermissions":{"permissions":[],"origins":[]}},
              {"id":"c@x","type":"theme","location":"app-profile","active":false},
              {"id":"d@x","type":"extension","location":"app-profile","active":true,
               "installTelemetryInfo":{"source":"enterprise-policy"},
               "userPermissions":{"permissions":["storage"],"origins":[]}}
            ]}"#,
        )
        .unwrap();
        let (v, err) = read_firefox(d.path(), false);
        assert!(err.is_none());
        assert_eq!(v.len(), 4);
        assert_eq!(v[0].risk, ExtensionRisk::High);
        assert_eq!(v[1].kind, "component");
        assert_eq!(v[2].kind, "theme");
        assert_eq!(v[3].install_source, "policy");
        let s = summarize(&v);
        assert_eq!((s.installed, s.policy_installed, s.high_risk), (3, 1, 1));
    }
}
