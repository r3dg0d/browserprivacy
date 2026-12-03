//! Read-only audit of Chromium-family profiles.
//!
//! Sources: `<profile>/Preferences` (per-profile) and `<user-data>/Local
//! State` (browser-wide, holds the secure-DNS setting). Only specific keys
//! are read; nothing else from these files is copied into the output.
//! Credential stores (Login Data, Cookies, Web Data) are never opened.

use super::types::*;
use anyhow::Result;
use serde_json::Value;
use std::fs;
use std::path::Path;

/// Read and parse a JSON file, distinguishing missing, unreadable and invalid.
fn load_json(path: &Path, label: &str) -> (Option<Value>, SourceStatus) {
    match fs::read(path) {
        Ok(bytes) => match serde_json::from_slice::<Value>(&bytes) {
            Ok(v) if v.is_object() => (Some(v), SourceStatus::Parsed { file: label.into() }),
            Ok(_) => (
                None,
                SourceStatus::Invalid {
                    file: label.into(),
                    error: "top level is not a JSON object".into(),
                },
            ),
            Err(e) => (
                None,
                SourceStatus::Invalid {
                    file: label.into(),
                    error: e.to_string(),
                },
            ),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            (None, SourceStatus::Missing { file: label.into() })
        }
        Err(e) => (
            None,
            SourceStatus::Unreadable {
                file: label.into(),
                error: e.to_string(),
            },
        ),
    }
}

fn json_path<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(v, |cur, part| cur.get(part))
}

fn scalar(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Look up `key` in a parsed source; absent keys become `NotSet` with the
/// documented default, and an unparsed source makes the result `Unavailable`.
fn setting(
    src: Option<&Value>,
    status: &SourceStatus,
    key: &str,
    default: &str,
    meaning: impl Fn(&Value) -> Option<String>,
) -> Setting {
    let Some(v) = src else {
        return Setting::Unavailable {
            reason: status.reason(),
        };
    };
    match json_path(v, key) {
        Some(val) => Setting::Set {
            key: key.into(),
            value: scalar(val),
            source: match status {
                SourceStatus::Parsed { file } => file.clone(),
                _ => String::new(),
            },
            meaning: meaning(val),
        },
        None => Setting::NotSet {
            key: key.into(),
            default: default.into(),
        },
    }
}

fn content_setting_meaning(v: &Value) -> Option<String> {
    Some(
        match v.as_i64()? {
            0 => "default",
            1 => "allow",
            2 => "block",
            3 => "ask",
            4 => "session only",
            5 => "detect important content",
            _ => return None,
        }
        .into(),
    )
}

pub fn audit_chromium(profile: &ProfileRef, opts: AuditOptions) -> Result<ProfileAudit> {
    let mut audit = ProfileAudit::new(profile);
    audit
        .notes
        .push("Read-only audit. Login Data, Cookies and Web Data are never opened.".into());

    let (prefs, prefs_status) = load_json(&profile.path.join("Preferences"), "Preferences");
    let local_state_path = profile.path.parent().map(|p| p.join("Local State"));
    let (local, local_status) = match &local_state_path {
        Some(p) => load_json(p, "Local State"),
        None => (
            None,
            SourceStatus::Missing {
                file: "Local State".into(),
            },
        ),
    };
    audit.sources = vec![prefs_status.clone(), local_status.clone()];
    let p = prefs.as_ref();

    audit.webrtc = setting(
        p,
        &prefs_status,
        "webrtc.ip_handling_policy",
        "default (local IPs hidden behind mDNS; public IP exposed via STUN)",
        |v| {
            Some(
                match v.as_str()? {
                    "default" => "all interfaces; local IPs obfuscated with mDNS",
                    "default_public_and_private_interfaces" => {
                        "default route, public and private addresses"
                    }
                    "default_public_interface_only" => "default route, public address only",
                    "disable_non_proxied_udp" => "UDP only through a proxy (strictest)",
                    _ => return None,
                }
                .into(),
            )
        },
    );
    audit.doh = setting(
        local.as_ref(),
        &local_status,
        "dns_over_https.mode",
        "automatic (upgrade to DoH when the system resolver supports it)",
        |v| {
            Some(
                match v.as_str()? {
                    "off" => "secure DNS off",
                    "automatic" => "use DoH when the current resolver supports it",
                    "secure" => "always use the configured DoH provider",
                    _ => return None,
                }
                .into(),
            )
        },
    );
    audit.proxy = setting(
        p,
        &prefs_status,
        "proxy.mode",
        "system proxy settings",
        |_| None,
    );
    audit.cookie_policy = setting(
        p,
        &prefs_status,
        "profile.default_content_setting_values.cookies",
        "allow",
        content_setting_meaning,
    );
    audit.third_party_cookies = match setting(p, &prefs_status, "profile.cookie_controls_mode", "", |v| {
        Some(
            match v.as_i64()? {
                0 => "third-party cookies allowed",
                1 => "third-party cookies blocked",
                2 => "third-party cookies blocked in incognito only",
                _ => return None,
            }
            .into(),
        )
    }) {
        Setting::NotSet { .. } => setting(
            p,
            &prefs_status,
            "profile.block_third_party_cookies",
            "depends on browser and version (Chrome allows third-party cookies by default; some forks block them)",
            |v| v.as_bool().map(|b| if b { "blocked" } else { "allowed" }.into()),
        ),
        other => other,
    };

    audit.storage = StorageFootprint {
        local_storage: DirStats::of(&profile.path.join("Local Storage")),
        indexed_db: DirStats::of(&profile.path.join("IndexedDB")),
        service_worker: DirStats::of(&profile.path.join("Service Worker")),
    };
    audit.permissions = permissions(p, &prefs_status, opts);
    audit.extensions = read_extensions(&profile.path, p);
    audit.suggestions = suggestions(&audit);

    for forbidden in ["Login Data", "Cookies", "Web Data"] {
        if profile.path.join(forbidden).exists() {
            audit
                .notes
                .push(format!("'{forbidden}' present (not opened)"));
        }
    }
    Ok(audit)
}

const PERMS: [(&str, &str); 4] = [
    ("media_stream_camera", "camera"),
    ("media_stream_mic", "microphone"),
    ("geolocation", "location"),
    ("notifications", "notifications"),
];

fn permissions(prefs: Option<&Value>, status: &SourceStatus, opts: AuditOptions) -> Permissions {
    let Some(v) = prefs else {
        return Permissions {
            unavailable: Some(status.reason()),
            ..Permissions::default()
        };
    };
    let mut out = Permissions {
        unavailable: None,
        sites: opts.show_sites.then(Vec::new),
        ..Permissions::default()
    };
    for (key, label) in PERMS {
        out.defaults.push(PermissionDefault {
            permission: label.into(),
            setting: setting(
                Some(v),
                status,
                &format!("profile.default_content_setting_values.{key}"),
                "ask",
                content_setting_meaning,
            ),
        });
        let mut c = PermissionCounts {
            permission: label.into(),
            ..Default::default()
        };
        if let Some(obj) = json_path(v, &format!("profile.content_settings.exceptions.{key}"))
            .and_then(Value::as_object)
        {
            for (site, meta) in obj {
                // Only the numeric `setting` is read; timestamps and other
                // per-site metadata are ignored.
                let s = meta.get("setting").and_then(Value::as_i64);
                match s {
                    Some(1) => c.allowed += 1,
                    Some(2) => c.blocked += 1,
                    Some(3) => c.ask += 1,
                    _ => c.other += 1,
                }
                if let Some(sites) = out.sites.as_mut() {
                    sites.push(PermissionInfo {
                        site: site.clone(),
                        permission: label.into(),
                        state: s
                            .and_then(|n| content_setting_meaning(&Value::from(n)))
                            .unwrap_or_else(|| "unknown".into()),
                    });
                }
            }
        }
        out.exceptions.push(c);
    }
    out
}

fn read_extensions(profile: &Path, prefs: Option<&Value>) -> Vec<ExtensionInfo> {
    let mut out = Vec::new();
    let settings = prefs
        .and_then(|p| json_path(p, "extensions.settings"))
        .and_then(Value::as_object);
    if let Some(settings) = settings {
        for (id, meta) in settings {
            let manifest = meta.get("manifest");
            out.push(ExtensionInfo {
                id: id.clone(),
                name: manifest
                    .and_then(|m| m.get("name"))
                    .and_then(Value::as_str)
                    .map(str::to_string),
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
                        meta.get("disable_reasons").map(|r| {
                            r.as_u64() == Some(0) || r.as_array().is_some_and(|a| a.is_empty())
                        })
                    }),
            });
        }
    }
    if out.is_empty() {
        if let Ok(rd) = fs::read_dir(profile.join("Extensions")) {
            for ent in rd.flatten() {
                if ent.file_type().is_ok_and(|t| t.is_dir()) {
                    out.push(ExtensionInfo {
                        id: ent.file_name().to_string_lossy().into(),
                        ..Default::default()
                    });
                }
            }
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

fn suggestions(a: &ProfileAudit) -> Vec<String> {
    let mut s = Vec::new();
    let unknown = |what: &str, st: &Setting| {
        if let Setting::Unavailable { reason } = st {
            Some(format!("{what} could not be checked: {reason}"))
        } else {
            None
        }
    };
    for (what, st) in [
        ("WebRTC IP handling", &a.webrtc),
        ("Secure DNS", &a.doh),
        ("Third-party cookies", &a.third_party_cookies),
    ] {
        if let Some(m) = unknown(what, st) {
            s.push(m);
        }
    }
    match a.webrtc.value() {
        Some("disable_non_proxied_udp") | Some("default_public_interface_only") => {}
        _ if matches!(a.webrtc, Setting::Unavailable { .. }) => {}
        _ => s.push(
            "WebRTC can expose your public IP through STUN even with a proxy. Set the WebRtcIPHandling policy to \
             'disable_non_proxied_udp' if you route traffic through a proxy (a VPN tunnel already covers it)."
                .into(),
        ),
    }
    match a.doh.value() {
        Some("off") => s.push("Secure DNS is off; enable it (Settings → Privacy and security → Security) unless your VPN handles DNS.".into()),
        None if matches!(a.doh, Setting::NotSet { .. }) => {
            s.push("Secure DNS is on its default 'automatic' mode; choose a provider ('secure') if you want it enforced.".into())
        }
        _ => {}
    }
    let tp_allowed = match &a.third_party_cookies {
        Setting::Set { value, key, .. } if key.ends_with("cookie_controls_mode") => value == "0",
        Setting::Set { value, .. } => value == "false",
        Setting::NotSet { .. } => true,
        Setting::Unavailable { .. } => false,
    };
    if tp_allowed {
        s.push("Third-party cookies may be allowed; block them in Settings → Privacy and security → Third-party cookies.".into());
    }
    let allowed: u64 = a.permissions.exceptions.iter().map(|c| c.allowed).sum();
    if allowed > 0 {
        s.push(format!("{allowed} site(s) hold camera/mic/location/notification permission; review them in Settings → Site settings."));
    }
    if !a.extensions.is_empty() {
        s.push(format!(
            "{} extension(s) installed; remove any you do not use.",
            a.extensions.len()
        ));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn profile(dir: &Path) -> ProfileRef {
        ProfileRef {
            browser: "Chromium".into(),
            family: BrowserFamily::Chromium,
            name: "Default".into(),
            path: dir.to_path_buf(),
        }
    }

    fn setup(prefs: Option<&str>, local_state: Option<&str>) -> TempDir {
        let root = TempDir::new().unwrap();
        let p = root.path().join("Default");
        fs::create_dir(&p).unwrap();
        if let Some(x) = prefs {
            fs::write(p.join("Preferences"), x).unwrap();
        }
        if let Some(x) = local_state {
            fs::write(root.path().join("Local State"), x).unwrap();
        }
        root
    }

    fn run(root: &TempDir, show_sites: bool) -> ProfileAudit {
        audit_chromium(
            &profile(&root.path().join("Default")),
            AuditOptions { show_sites },
        )
        .unwrap()
    }

    #[test]
    fn invalid_preferences_are_unavailable_not_defaults() {
        let root = setup(
            Some("{ this is not json"),
            Some(r#"{"dns_over_https":{"mode":"secure"}}"#),
        );
        let a = run(&root, false);
        assert!(matches!(a.sources[0], SourceStatus::Invalid { .. }));
        assert!(matches!(a.webrtc, Setting::Unavailable { .. }));
        assert!(matches!(a.third_party_cookies, Setting::Unavailable { .. }));
        assert!(a.permissions.unavailable.is_some());
        // Local State still parsed independently.
        assert_eq!(a.doh.value(), Some("secure"));
        // No suggestion pretends a setting is weak when it is unknown.
        assert!(!a.suggestions.iter().any(|s| s.contains("may be allowed")));
        assert!(a
            .suggestions
            .iter()
            .any(|s| s.contains("could not be checked")));
    }

    #[test]
    fn missing_keys_are_not_set_with_defaults() {
        let root = setup(Some("{}"), None);
        let a = run(&root, false);
        assert!(matches!(a.webrtc, Setting::NotSet { .. }));
        assert!(matches!(a.cookie_policy, Setting::NotSet { .. }));
        assert!(
            matches!(a.doh, Setting::Unavailable { .. }),
            "Local State missing"
        );
        assert!(matches!(a.sources[1], SourceStatus::Missing { .. }));
    }

    #[test]
    fn explicit_values_and_meanings() {
        let prefs = r#"{"webrtc":{"ip_handling_policy":"disable_non_proxied_udp"},
            "profile":{"cookie_controls_mode":1,"default_content_setting_values":{"cookies":2,"geolocation":2}}}"#;
        let root = setup(Some(prefs), Some(r#"{"dns_over_https":{"mode":"off"}}"#));
        let a = run(&root, false);
        match &a.third_party_cookies {
            Setting::Set { meaning, .. } => {
                assert_eq!(meaning.as_deref(), Some("third-party cookies blocked"))
            }
            o => panic!("{o:?}"),
        }
        assert!(a
            .suggestions
            .iter()
            .any(|s| s.contains("Secure DNS is off")));
        assert!(!a.suggestions.iter().any(|s| s.contains("WebRTC")));
        let geo = a
            .permissions
            .defaults
            .iter()
            .find(|d| d.permission == "location")
            .unwrap();
        assert_eq!(geo.setting.value(), Some("2"));
    }

    #[test]
    fn permission_sites_are_redacted_by_default() {
        let prefs = r#"{"profile":{"content_settings":{"exceptions":{
            "geolocation":{"https://maps.example,*":{"setting":1,"last_modified":"1339"},"https://b.example,*":{"setting":2}},
            "notifications":{"https://news.example,*":{"last_modified":"1"}}}}}}"#;
        let root = setup(Some(prefs), None);
        let a = run(&root, false);
        assert!(a.permissions.sites.is_none());
        let json = serde_json::to_string(&a).unwrap();
        assert!(!json.contains("maps.example"));
        assert!(!json.contains("last_modified"));
        let geo = a
            .permissions
            .exceptions
            .iter()
            .find(|c| c.permission == "location")
            .unwrap();
        assert_eq!((geo.allowed, geo.blocked), (1, 1));
        let n = a
            .permissions
            .exceptions
            .iter()
            .find(|c| c.permission == "notifications")
            .unwrap();
        assert_eq!(n.other, 1);

        let shown = run(&root, true);
        assert_eq!(shown.permissions.sites.as_ref().unwrap().len(), 3);
    }

    #[test]
    fn storage_is_reported_as_files_and_bytes() {
        let root = setup(Some("{}"), None);
        let sw = root.path().join("Default/Service Worker/Database");
        fs::create_dir_all(&sw).unwrap();
        for f in ["000003.log", "CURRENT", "LOCK", "MANIFEST-000001"] {
            fs::write(sw.join(f), b"abcd").unwrap();
        }
        let a = run(&root, false);
        let s = a.storage.service_worker.unwrap();
        assert_eq!(
            s,
            DirStats {
                files: 4,
                bytes: 16
            }
        );
        assert!(a.storage.local_storage.is_none());
    }

    #[test]
    fn non_object_json_is_invalid() {
        let root = setup(Some("[1,2,3]"), None);
        let a = run(&root, false);
        assert!(matches!(a.sources[0], SourceStatus::Invalid { .. }));
    }
}
