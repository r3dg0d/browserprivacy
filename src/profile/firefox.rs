//! Read-only audit of Firefox-family profiles (Firefox, LibreWolf, Zen,
//! Floorp, Waterfox, Tor Browser, Mullvad Browser).
//!
//! Sources: `prefs.js`, `user.js`, `compatibility.ini`, `extensions.json`,
//! `policies.json` and autoconfig. `logins.json`, `key4.db`,
//! `cookies.sqlite` and `permissions.sqlite` are never opened.

use super::checks::{firefox_checks, Ctx};
use super::extensions;
use super::policy;
use super::resolve::{load_text, Layer, LayerKind, Resolver};
use super::types::*;
use super::version;
use anyhow::Result;
use regex::Regex;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::OnceLock;

fn pref_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?m)^\s*(user_pref|pref|lockPref|defaultPref|sticky_pref)\(\s*"([^"]+)"\s*,\s*(.+?)\s*\)\s*;"#,
        )
        .unwrap()
    })
}

/// Parse `user_pref`/`pref`/`lockPref`/`defaultPref` calls: (function, key, value).
/// String values lose their quotes; other values are kept verbatim.
pub fn parse_pref_calls(content: &str) -> Vec<(String, String, String)> {
    pref_re()
        .captures_iter(content)
        .map(|c| {
            (
                c[1].to_string(),
                c[2].to_string(),
                c[3].trim().trim_matches('"').to_string(),
            )
        })
        .collect()
}

/// Parse `user_pref("key", value);` lines.
pub fn parse_prefs_js(content: &str) -> HashMap<String, String> {
    parse_pref_calls(content)
        .into_iter()
        .filter(|(f, _, _)| f == "user_pref")
        .map(|(_, k, v)| (k, v))
        .collect()
}

pub fn defaults_known(browser_id: &str) -> bool {
    browser_id.split(['-', '.']).next() == Some("firefox")
}

pub fn audit_firefox(profile: &ProfileRef, opts: &AuditOptions) -> Result<ProfileAudit> {
    let mut audit = ProfileAudit::new(profile);
    audit
        .notes
        .push("Read-only audit. logins.json, key4.db, cookies.sqlite and permissions.sqlite are never opened.".into());

    let (prefs, prefs_status) = load_text(&profile.path.join("prefs.js"), "prefs.js");
    let (user, user_status) = load_text(&profile.path.join("user.js"), "user.js");
    audit.sources = vec![prefs_status.clone(), user_status];

    let (ver, compat) = version::firefox(&profile.path);
    audit.browser_version = ver;
    let install = compat.as_deref().and_then(policy::firefox_install_dir);
    let mut system_files: Vec<PathBuf> = vec![];
    if defaults_known(&profile.browser_id) {
        system_files.push(opts.sysroot.join("etc/firefox/policies/policies.json"));
    }
    let install_ok = install.as_ref().filter(|d| d.is_dir());
    let mut pol = policy::load_firefox(&system_files, install_ok.map(|p| p.as_path()));
    if install.is_some() && install_ok.is_none() {
        pol.report.checked.push(
            "installation directory from compatibility.ini is not accessible (e.g. Flatpak or removed); distribution policies and autoconfig not checked"
                .into(),
        );
    }

    let mut r = Resolver::default();
    r.add_status(&prefs_status);
    r.layers.extend(pol.layers.iter().cloned());
    // user.js is applied at every start and wins over prefs.js.
    if let Some(u) = &user {
        r.layers.push(Layer::flat(
            LayerKind::Profile,
            "user.js",
            parse_prefs_js(u),
        ));
    }
    if let Some(p) = &prefs {
        r.layers.push(Layer::flat(
            LayerKind::Profile,
            "prefs.js",
            parse_prefs_js(p),
        ));
    }
    audit.policies = pol.report;

    let ctx = Ctx {
        r: &r,
        major: audit.browser_version.engine_major,
        defaults_known: defaults_known(&profile.browser_id),
    };
    audit.checks = firefox_checks(&ctx);
    let checks = audit.checks.clone();
    let get = |id: &str| {
        checks
            .iter()
            .find(|c| c.id == id)
            .map(|c| c.setting.clone())
    };
    let pc = get("webrtc.enabled").unwrap_or(audit.webrtc.clone());
    audit.webrtc = if pc.value() == Some("false") {
        pc
    } else {
        get("webrtc.default_address_only").unwrap_or(pc)
    };
    audit.doh = get("dns.doh_mode").unwrap_or(audit.doh.clone());
    audit.proxy = get("proxy.mode").unwrap_or(audit.proxy.clone());
    audit.cookie_policy = get("cookies.behavior").unwrap_or(audit.cookie_policy.clone());
    audit.third_party_cookies = audit.cookie_policy.clone();

    audit.storage = StorageFootprint {
        local_storage: DirStats::of(&profile.path.join("storage/default")),
        indexed_db: None,
        service_worker: DirStats::of(&profile.path.join("serviceworker.txt")),
    };
    audit.permissions = Permissions {
        unavailable: Some(
            "Firefox keeps site permissions in permissions.sqlite, which this tool does not open"
                .into(),
        ),
        ..Permissions::default()
    };
    let (exts, ext_err) = extensions::read_firefox(&profile.path, opts.show_sites);
    if let Some(e) = ext_err {
        audit
            .notes
            .push(format!("Extension inventory unavailable: {e}"));
    }
    audit.extensions = exts;
    audit.extension_summary = extensions::summarize(&audit.extensions);
    audit.suggestions = super::suggestions(&audit);
    Ok(audit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn pref(dir: &std::path::Path, id: &str) -> ProfileRef {
        ProfileRef {
            browser: "Firefox".into(),
            family: BrowserFamily::Firefox,
            name: "x".into(),
            path: dir.to_path_buf(),
            id: format!("{id}/x"),
            browser_id: id.into(),
            root: dir.to_path_buf(),
        }
    }

    fn opts(sys: &std::path::Path) -> AuditOptions {
        AuditOptions {
            show_sites: false,
            sysroot: sys.to_path_buf(),
        }
    }

    #[test]
    fn missing_prefs_is_unavailable_absent_key_is_default() {
        let d = tempfile::tempdir().unwrap();
        let sys = tempfile::tempdir().unwrap();
        let p = pref(d.path(), "firefox");
        let a = audit_firefox(&p, &opts(sys.path())).unwrap();
        assert!(matches!(a.webrtc, Setting::Unavailable { .. }));
        assert!(matches!(a.sources[0], SourceStatus::Missing { .. }));
        assert!(a.browser_version.unavailable.is_some());

        fs::write(
            d.path().join("prefs.js"),
            "user_pref(\"network.trr.mode\", 3);\n",
        )
        .unwrap();
        let a = audit_firefox(&p, &opts(sys.path())).unwrap();
        assert!(matches!(a.cookie_policy, Setting::NotSet { .. }));
        assert_eq!(a.doh.value(), Some("3"));
        assert!(!a.suggestions.iter().any(|s| s.contains("DNS-over-HTTPS")));
    }

    #[test]
    fn parse_prefs() {
        let content = r#"
user_pref("media.peerconnection.enabled", false);
user_pref("network.trr.mode", 2);
user_pref("network.cookie.cookieBehavior", 5);
lockPref("x.y", "z");
"#;
        let m = parse_prefs_js(content);
        assert_eq!(
            m.get("media.peerconnection.enabled").map(|s| s.as_str()),
            Some("false")
        );
        assert_eq!(m.get("network.trr.mode").map(|s| s.as_str()), Some("2"));
        assert!(!m.contains_key("x.y"));
        let calls = parse_pref_calls(content);
        assert_eq!(calls.last().unwrap().0, "lockPref");
        assert_eq!(calls.last().unwrap().2, "z");
    }

    #[test]
    fn user_js_wins_and_system_policy_wins_over_both() {
        let d = tempfile::tempdir().unwrap();
        let sys = tempfile::tempdir().unwrap();
        fs::write(
            d.path().join("prefs.js"),
            "user_pref(\"network.trr.mode\", 5);\nuser_pref(\"network.cookie.cookieBehavior\", 0);\n",
        )
        .unwrap();
        fs::write(
            d.path().join("user.js"),
            "user_pref(\"network.trr.mode\", 2);\n",
        )
        .unwrap();
        fs::write(
            d.path().join("compatibility.ini"),
            "[Compatibility]\nLastVersion=128.0_1/1\n",
        )
        .unwrap();
        let p = pref(d.path(), "firefox");
        let a = audit_firefox(&p, &opts(sys.path())).unwrap();
        assert_eq!(a.doh.value(), Some("2"));
        match &a.doh {
            Setting::Set { source, .. } => assert_eq!(source, "user.js"),
            o => panic!("{o:?}"),
        }
        assert_eq!(
            a.check("cookies.behavior").unwrap().assessment,
            Assessment::Weak
        );

        let pdir = sys.path().join("etc/firefox/policies");
        fs::create_dir_all(&pdir).unwrap();
        fs::write(
            pdir.join("policies.json"),
            r#"{"policies":{"Cookies":{"Behavior":"reject-tracker-and-partition-foreign"}}}"#,
        )
        .unwrap();
        let a = audit_firefox(&p, &opts(sys.path())).unwrap();
        match &a.cookie_policy {
            Setting::Set {
                source,
                policy,
                overridden_value,
                ..
            } => {
                assert_eq!(source, "policy");
                assert_eq!(policy.as_deref(), Some("Cookies"));
                assert_eq!(overridden_value.as_deref(), Some("0"));
            }
            o => panic!("{o:?}"),
        }
        assert_eq!(a.policies.policies[0].name, "Cookies");

        // Forks do not read /etc/firefox/policies.
        let lw = pref(d.path(), "librewolf");
        let a = audit_firefox(&lw, &opts(sys.path())).unwrap();
        assert_eq!(a.cookie_policy.value(), Some("0"));
    }
}
