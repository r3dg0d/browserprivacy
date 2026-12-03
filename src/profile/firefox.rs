use super::types::*;
use anyhow::Result;
use regex::Regex;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

/// Load prefs.js/user.js, keeping "missing" and "unreadable" distinct.
fn load_prefs(path: &Path, label: &str) -> (Option<HashMap<String, String>>, SourceStatus) {
    match fs::read_to_string(path) {
        Ok(c) => (
            Some(parse_prefs_js(&c)),
            SourceStatus::Parsed { file: label.into() },
        ),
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

pub fn audit_firefox(profile: &ProfileRef, opts: AuditOptions) -> Result<ProfileAudit> {
    let _ = opts;
    let mut audit = ProfileAudit::new(profile);
    audit
        .notes
        .push("Read-only audit. logins.json, key4.db, cookies.sqlite and permissions.sqlite are never opened.".into());

    let (prefs, prefs_status) = load_prefs(&profile.path.join("prefs.js"), "prefs.js");
    let (user, user_status) = load_prefs(&profile.path.join("user.js"), "user.js");
    audit.sources = vec![prefs_status.clone(), user_status];
    // prefs.js only lists values that differ from Firefox's defaults, so an
    // absent key means "default" — but only if prefs.js itself was readable.
    let get =
        |key: &str, default: &str, meaning: &dyn Fn(&str) -> Option<&'static str>| -> Setting {
            let found = user
                .as_ref()
                .and_then(|u| u.get(key).map(|v| (v, "user.js")))
                .or_else(|| {
                    prefs
                        .as_ref()
                        .and_then(|p| p.get(key).map(|v| (v, "prefs.js")))
                });
            match found {
                Some((v, src)) => Setting::Set {
                    key: key.into(),
                    value: v.clone(),
                    source: src.into(),
                    meaning: meaning(v).map(str::to_string),
                },
                None if prefs.is_some() => Setting::NotSet {
                    key: key.into(),
                    default: default.into(),
                },
                None => Setting::Unavailable {
                    reason: prefs_status.reason(),
                },
            }
        };

    audit.webrtc = match get(
        "media.peerconnection.enabled",
        "true (WebRTC enabled)",
        &|v| {
            Some(if v == "false" {
                "WebRTC disabled"
            } else {
                "WebRTC enabled"
            })
        },
    ) {
        Setting::Set { value, .. } if value == "false" => {
            get("media.peerconnection.enabled", "", &|_| {
                Some("WebRTC disabled")
            })
        }
        _ => get(
            "media.peerconnection.ice.default_address_only",
            "false (all interfaces may be used for ICE candidates)",
            &|v| {
                Some(if v == "true" {
                    "only the default route's address is used"
                } else {
                    "all interfaces"
                })
            },
        ),
    };
    audit.doh = get(
        "network.trr.mode",
        "0 (off unless enabled by region rollout)",
        &|v| {
            Some(match v {
                "0" => "default/off",
                "2" => "DoH first, fall back to system DNS",
                "3" => "DoH only",
                "5" => "explicitly off",
                _ => return None,
            })
        },
    );
    audit.proxy = get(
        "network.proxy.type",
        "5 (use system proxy settings)",
        &|v| {
            Some(match v {
                "0" => "no proxy",
                "1" => "manual proxy",
                "2" => "PAC URL",
                "4" => "auto-detect",
                "5" => "system settings",
                _ => return None,
            })
        },
    );
    let cookie_meaning = |v: &str| -> Option<&'static str> {
        Some(match v {
            "0" => "accept all cookies",
            "1" => "block all third-party cookies",
            "2" => "block all cookies",
            "3" => "block cookies from unvisited sites",
            "4" => "block cross-site tracking cookies",
            "5" => "Total Cookie Protection (partition third-party cookies)",
            _ => return None,
        })
    };
    audit.cookie_policy = get(
        "network.cookie.cookieBehavior",
        "5 (Total Cookie Protection)",
        &cookie_meaning,
    );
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
    audit.extensions = read_firefox_extensions(&profile.path);
    audit.suggestions = firefox_suggestions(&audit);
    Ok(audit)
}

/// Parse user_pref("key", value); lines.
pub fn parse_prefs_js(content: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let re = Regex::new(r#"user_pref\(\s*"([^"]+)"\s*,\s*(.+?)\s*\);"#).unwrap();
    for cap in re.captures_iter(content) {
        let key = cap[1].to_string();
        let val = cap[2].trim().trim_matches('"').to_string();
        map.insert(key, val);
    }
    map
}

fn read_firefox_extensions(profile: &Path) -> Vec<ExtensionInfo> {
    let path = profile.join("extensions.json");
    let Ok(content) = fs::read_to_string(path) else {
        return vec![];
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&content) else {
        return vec![];
    };
    let mut out = Vec::new();
    if let Some(addons) = v.get("addons").and_then(|a| a.as_array()) {
        for a in addons {
            let id = a
                .get("id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            if id.is_empty() {
                continue;
            }
            // Skip themes optionally? include all
            out.push(ExtensionInfo {
                id,
                name: a
                    .get("defaultLocale")
                    .and_then(|d| d.get("name"))
                    .and_then(|x| x.as_str())
                    .map(str::to_string)
                    .or_else(|| a.get("name").and_then(|x| x.as_str()).map(str::to_string)),
                version: a
                    .get("version")
                    .and_then(|x| x.as_str())
                    .map(str::to_string),
                enabled: a.get("active").and_then(|x| x.as_bool()),
            });
        }
    }
    out
}

fn firefox_suggestions(a: &ProfileAudit) -> Vec<String> {
    let mut s = Vec::new();
    if let Setting::Unavailable { reason } = &a.webrtc {
        s.push(format!("Settings could not be checked: {reason}"));
        return s;
    }
    match (&a.webrtc, a.webrtc.value()) {
        (Setting::Set { key, .. }, Some("false")) if key.ends_with("enabled") => {}
        (_, Some("true")) => {}
        _ => s.push(
            "WebRTC may reveal local and public addresses; set media.peerconnection.ice.default_address_only=true \
             (or media.peerconnection.enabled=false if you do not need WebRTC)."
                .into(),
        ),
    }
    match a.doh.value() {
        Some("2") | Some("3") => {}
        _ => s.push("DNS-over-HTTPS is not enforced; set network.trr.mode to 3 (or 2) unless your VPN handles DNS.".into()),
    }
    if matches!(a.cookie_policy.value(), Some("0") | Some("3")) {
        s.push("Cookie policy allows cross-site tracking; use Total Cookie Protection (cookieBehavior 5).".into());
    }
    if !a.extensions.is_empty() {
        s.push(format!(
            "{} add-on(s) installed; remove any you do not use.",
            a.extensions.len()
        ));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_prefs_is_unavailable_absent_key_is_default() {
        let d = tempfile::tempdir().unwrap();
        let p = ProfileRef {
            browser: "Firefox".into(),
            family: BrowserFamily::Firefox,
            name: "x".into(),
            path: d.path().to_path_buf(),
        };
        let a = audit_firefox(&p, AuditOptions::default()).unwrap();
        assert!(matches!(a.webrtc, Setting::Unavailable { .. }));
        assert!(matches!(a.sources[0], SourceStatus::Missing { .. }));

        fs::write(
            d.path().join("prefs.js"),
            "user_pref(\"network.trr.mode\", 3);\n",
        )
        .unwrap();
        let a = audit_firefox(&p, AuditOptions::default()).unwrap();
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
"#;
        let m = parse_prefs_js(content);
        assert_eq!(
            m.get("media.peerconnection.enabled").map(|s| s.as_str()),
            Some("false")
        );
        assert_eq!(m.get("network.trr.mode").map(|s| s.as_str()), Some("2"));
    }
}
