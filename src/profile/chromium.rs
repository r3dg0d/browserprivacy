//! Read-only audit of Chromium-family profiles.
//!
//! Sources: `<profile>/Preferences` (per-profile), `<user-data>/Local
//! State` (browser-wide: secure DNS, metrics), `<user-data>/Last Version`,
//! enterprise policy files, and extension manifests. Only specific keys are
//! read; nothing else from these files is copied into the output.
//! Credential stores (Login Data, Cookies, Web Data) are never opened.

use super::checks::{chromium_checks, content_setting_meaning, Ctx};
use super::extensions;
use super::policy;
use super::resolve::{json_path, load_json, Layer, LayerKind, Resolver};
use super::types::*;
use super::version;
use anyhow::Result;
use serde_json::Value;
use std::path::Path;

/// Browsers known to keep upstream Chromium defaults for the checked keys.
pub fn defaults_known(browser_id: &str) -> bool {
    matches!(
        browser_id.split(['-', '.']).next().unwrap_or(""),
        "chromium" | "chrome" | "edge" | "cft"
    )
}

pub fn audit_chromium(profile: &ProfileRef, opts: &AuditOptions) -> Result<ProfileAudit> {
    let mut audit = ProfileAudit::new(profile);
    audit
        .notes
        .push("Read-only audit. Login Data, Cookies and Web Data are never opened.".into());

    let (prefs, prefs_status) = load_json(&profile.path.join("Preferences"), "Preferences");
    let user_data = if profile.root.as_os_str().is_empty() {
        profile
            .path
            .parent()
            .unwrap_or(Path::new("/"))
            .to_path_buf()
    } else {
        profile.root.clone()
    };
    let (local, local_status) = load_json(&user_data.join("Local State"), "Local State");
    audit.sources = vec![prefs_status.clone(), local_status.clone()];

    let pol = policy::load_chromium(policy::chromium_policy_dirs(
        &profile.browser_id,
        &opts.sysroot,
    ));
    let mut r = Resolver::default();
    r.add_status(&prefs_status);
    r.add_status(&local_status);
    r.layers.extend(pol.layers.iter().cloned());
    if let Some(p) = &prefs {
        r.layers
            .push(Layer::json(LayerKind::Profile, "Preferences", p.clone()));
    }
    if let Some(l) = &local {
        r.layers
            .push(Layer::json(LayerKind::Profile, "Local State", l.clone()));
    }
    audit.policies = pol.report;

    audit.browser_version = version::chromium(
        &user_data,
        prefs
            .as_ref()
            .and_then(|p| json_path(p, "extensions.last_chrome_version"))
            .and_then(Value::as_str)
            .map(str::to_string),
    );
    let ctx = Ctx {
        r: &r,
        major: audit.browser_version.engine_major,
        defaults_known: defaults_known(&profile.browser_id),
    };
    audit.checks = chromium_checks(&ctx);
    let checks = audit.checks.clone();
    let get = |id: &str| {
        checks
            .iter()
            .find(|c| c.id == id)
            .map(|c| c.setting.clone())
    };
    audit.webrtc = get("webrtc.ip_handling").unwrap_or(audit.webrtc.clone());
    audit.doh = get("dns.doh_mode").unwrap_or(audit.doh.clone());
    audit.proxy = get("proxy.mode").unwrap_or(audit.proxy.clone());
    audit.cookie_policy = get("cookies.default").unwrap_or(audit.cookie_policy.clone());
    audit.third_party_cookies =
        get("cookies.third_party").unwrap_or(audit.third_party_cookies.clone());

    audit.storage = StorageFootprint {
        local_storage: DirStats::of(&profile.path.join("Local Storage")),
        indexed_db: DirStats::of(&profile.path.join("IndexedDB")),
        service_worker: DirStats::of(&profile.path.join("Service Worker")),
    };
    audit.permissions = permissions(&r, prefs.as_ref(), &prefs_status, opts);

    // Some builds keep extension settings in "Secure Preferences"; only
    // `extensions.settings` is taken from it.
    let ext_src = match prefs
        .as_ref()
        .and_then(|p| json_path(p, "extensions.settings"))
        .and_then(Value::as_object)
    {
        Some(m) if !m.is_empty() => prefs.clone(),
        _ => load_json(
            &profile.path.join("Secure Preferences"),
            "Secure Preferences",
        )
        .0
        .filter(|v| json_path(v, "extensions.settings").is_some())
        .or(prefs.clone()),
    };
    audit.extensions = extensions::read_chromium(&profile.path, ext_src.as_ref(), opts.show_sites);
    audit.extension_summary = extensions::summarize(&audit.extensions);
    audit.suggestions = super::suggestions(&audit);

    for forbidden in ["Login Data", "Cookies", "Web Data"] {
        if profile.path.join(forbidden).exists() {
            audit
                .notes
                .push(format!("'{forbidden}' present (not opened)"));
        }
    }
    Ok(audit)
}

const PERMS: [(&str, &str); 5] = [
    ("media_stream_camera", "camera"),
    ("media_stream_mic", "microphone"),
    ("geolocation", "location"),
    ("notifications", "notifications"),
    ("cookies", "cookies"),
];

fn permissions(
    r: &Resolver,
    prefs: Option<&Value>,
    status: &SourceStatus,
    opts: &AuditOptions,
) -> Permissions {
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
        if label != "cookies" {
            out.defaults.push(PermissionDefault {
                permission: label.into(),
                setting: r.resolve(
                    &format!("profile.default_content_setting_values.{key}"),
                    "Preferences",
                    "ask",
                    &content_setting_meaning,
                ),
            });
        }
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
                            .and_then(|n| content_setting_meaning(&n.to_string()))
                            .unwrap_or_else(|| "unknown".into()),
                    });
                }
            }
        }
        out.exceptions.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn profile(dir: &Path, browser_id: &str) -> ProfileRef {
        ProfileRef {
            browser: "Chromium".into(),
            family: BrowserFamily::Chromium,
            name: "Default".into(),
            path: dir.to_path_buf(),
            id: format!("{browser_id}/Default"),
            browser_id: browser_id.into(),
            root: dir.parent().unwrap().to_path_buf(),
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

    fn run_with(root: &TempDir, show_sites: bool, browser: &str, sysroot: &Path) -> ProfileAudit {
        audit_chromium(
            &profile(&root.path().join("Default"), browser),
            &AuditOptions {
                show_sites,
                sysroot: sysroot.to_path_buf(),
            },
        )
        .unwrap()
    }

    fn run(root: &TempDir, show_sites: bool) -> ProfileAudit {
        let empty = TempDir::new().unwrap();
        run_with(root, show_sites, "chromium", empty.path())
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
        assert_eq!(
            a.check("webrtc.ip_handling").unwrap().assessment,
            Assessment::Unknown
        );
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

    #[test]
    fn managed_policy_overrides_profile_and_unknown_prefs() {
        let root = setup(
            Some(
                r#"{"webrtc":{"ip_handling_policy":"default"},"profile":{"cookie_controls_mode":0}}"#,
            ),
            Some(r#"{"dns_over_https":{"mode":"off"}}"#),
        );
        fs::write(root.path().join("Last Version"), "131.0.1.2\n").unwrap();
        let sys = TempDir::new().unwrap();
        let m = sys.path().join("etc/chromium/policies/managed");
        fs::create_dir_all(&m).unwrap();
        fs::write(
            m.join("p.json"),
            r#"{"WebRtcIPHandling":"disable_non_proxied_udp","BlockThirdPartyCookies":true,"DnsOverHttpsMode":"secure","DnsOverHttpsTemplates":"https://doh.example/id-123/dns-query"}"#,
        )
        .unwrap();
        let a = run_with(&root, false, "helium", sys.path());
        assert_eq!(a.browser_version.engine_major, Some(131));
        match &a.webrtc {
            Setting::Set {
                source,
                policy,
                overridden_value,
                value,
                ..
            } => {
                assert_eq!(source, "policy");
                assert_eq!(value, "disable_non_proxied_udp");
                assert_eq!(policy.as_deref(), Some("WebRtcIPHandling"));
                assert_eq!(overridden_value.as_deref(), Some("default"));
            }
            o => panic!("{o:?}"),
        }
        assert_eq!(a.third_party_cookies.value(), Some("1"));
        assert_eq!(a.doh.value(), Some("secure"));
        let prov = a.check("dns.doh_provider").unwrap();
        assert_eq!(prov.setting.value(), Some("doh.example"));
        assert!(!serde_json::to_string(&a).unwrap().contains("id-123"));
        assert_eq!(a.policies.policies.len(), 4);
        assert!(!a
            .suggestions
            .iter()
            .any(|s| s.contains("Secure DNS is off")));
    }

    #[test]
    fn fork_defaults_are_not_judged() {
        let root = setup(Some("{}"), Some("{}"));
        let sys = TempDir::new().unwrap();
        let a = run_with(&root, false, "brave", sys.path());
        assert_eq!(
            a.check("cookies.third_party").unwrap().assessment,
            Assessment::Info
        );
        let c = run_with(&root, false, "chrome", sys.path());
        assert_eq!(
            c.check("cookies.third_party").unwrap().assessment,
            Assessment::Default
        );
    }
}
