//! Enterprise policy and autoconfig inspection (read-only).
//!
//! Chromium-family browsers on Linux read every `*.json` in
//! `<policy dir>/managed/` (mandatory) and `<policy dir>/recommended/`
//! (defaults the user may change). Firefox reads `policies.json` from
//! `/etc/firefox/policies/` and from the `distribution/` directory of the
//! installation, plus an optional autoconfig file (`mozilla.cfg`).
//!
//! Only the policies that correspond to a checked setting are mapped to
//! preference keys; for every other policy only its *name* is reported,
//! because policy values can contain URLs and host names.

use super::firefox::parse_pref_calls;
use super::resolve::{load_json, load_text, scalar, Layer, LayerKind};
use super::types::{PolicyEntry, PolicyReport, PolicySource, SourceStatus};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Policies that the audit understands, with the preference they decide.
/// Firefox-only policies are handled in [`firefox_policy_prefs`].
pub fn chromium_policy_pref(name: &str, v: &Value) -> Option<(&'static str, String)> {
    let s = || v.as_str().map(str::to_string);
    let n = || v.as_i64().map(|i| i.to_string());
    let b = || v.as_bool().map(|b| b.to_string());
    Some(match name {
        "WebRtcIPHandling" => ("webrtc.ip_handling_policy", s()?),
        "WebRtcLocalIpsAllowedUrls" => (
            "webrtc.local_ips_allowed_urls",
            v.as_array().map(|a| a.len().to_string())?,
        ),
        "WebRtcUdpPortRange" => ("webrtc.udp_port_range", s()?),
        "DnsOverHttpsMode" => ("dns_over_https.mode", s()?),
        "DnsOverHttpsTemplates" => ("dns_over_https.templates", s()?),
        "ProxyMode" => ("proxy.mode", s()?),
        "DefaultCookiesSetting" => ("profile.default_content_setting_values.cookies", n()?),
        "BlockThirdPartyCookies" => (
            "profile.cookie_controls_mode",
            if v.as_bool()? { "1" } else { "0" }.into(),
        ),
        "DefaultGeolocationSetting" => ("profile.default_content_setting_values.geolocation", n()?),
        "DefaultNotificationsSetting" => {
            ("profile.default_content_setting_values.notifications", n()?)
        }
        "PrivacySandboxAdTopicsEnabled" => ("privacy_sandbox.m1.topics_enabled", b()?),
        "PrivacySandboxSiteEnabledAdsEnabled" => ("privacy_sandbox.m1.fledge_enabled", b()?),
        "PrivacySandboxAdMeasurementEnabled" => ("privacy_sandbox.m1.ad_measurement_enabled", b()?),
        "NetworkPredictionOptions" => ("net.network_prediction_options", n()?),
        "MetricsReportingEnabled" => ("user_experience_metrics.reporting_enabled", b()?),
        _ => return None,
    })
}

/// Policy directories by browser. `None` means the location is not known.
pub fn chromium_policy_dirs(browser_key: &str, sysroot: &Path) -> Option<Vec<PathBuf>> {
    let etc = |p: &str| sysroot.join(p);
    let base = browser_key.split('-').next().unwrap_or(browser_key);
    Some(match base {
        // Helium is built from Chromium and reads the Chromium location
        // (the string is present in the Helium binary).
        "chromium" | "helium" | "ungoogled" => vec![etc("etc/chromium/policies")],
        "chrome" => vec![etc("etc/opt/chrome/policies")],
        "brave" => vec![etc("etc/brave/policies")],
        "edge" => vec![etc("etc/opt/edge/policies")],
        _ => return None,
    })
}

#[derive(Debug, Default)]
pub struct LoadedPolicies {
    pub layers: Vec<Layer>,
    pub report: PolicyReport,
    /// Merged managed policies (name -> value), for checks that need the
    /// raw policy (e.g. counting URL lists without printing them).
    pub managed: Map<String, Value>,
}

fn json_files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "json"))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Load Chromium managed and recommended policies from `dirs`.
pub fn load_chromium(dirs: Option<Vec<PathBuf>>) -> LoadedPolicies {
    let mut out = LoadedPolicies::default();
    let Some(dirs) = dirs else {
        out.report.unavailable = Some(
            "the enterprise policy location for this browser is not known, so policies were not checked"
                .into(),
        );
        return out;
    };
    for (scope, kind, source) in [
        ("managed", LayerKind::Override, "policy"),
        ("recommended", LayerKind::Fallback, "policy_recommended"),
    ] {
        let mut values = HashMap::new();
        let mut names = HashMap::new();
        for dir in &dirs {
            let d = dir.join(scope);
            out.report.checked.push(d.display().to_string());
            for f in json_files(&d) {
                let label = f.display().to_string();
                let (v, status) = load_json(&f, &label);
                let mut entries = 0;
                if let Some(Value::Object(map)) = v {
                    entries = map.len();
                    for (name, val) in map {
                        let mapped = chromium_policy_pref(&name, &val);
                        if let Some((key, s)) = &mapped {
                            values.insert(key.to_string(), s.clone());
                            names.insert(key.to_string(), name.clone());
                        }
                        out.report
                            .policies
                            .retain(|p: &PolicyEntry| !(p.name == name && p.scope == scope));
                        out.report.policies.push(PolicyEntry {
                            name: name.clone(),
                            scope: scope.into(),
                            affects: mapped.map(|(k, _)| k.to_string()),
                        });
                        if scope == "managed" {
                            out.managed.insert(name, val);
                        }
                    }
                }
                out.report.sources.push(PolicySource {
                    scope: scope.into(),
                    path: label,
                    status,
                    entries,
                });
            }
        }
        if !values.is_empty() {
            out.layers
                .push(Layer::flat(kind, source, values).with_policy_names(names));
        }
    }
    out
}

/// Preference key -> (value, policy name).
pub type PrefMap = HashMap<String, (String, String)>;

/// Map a Firefox `policies.json` object to preference values.
/// Returns (override prefs, fallback prefs, entries).
pub fn firefox_policy_prefs(policies: &Map<String, Value>) -> (PrefMap, PrefMap, Vec<PolicyEntry>) {
    let mut over = HashMap::new();
    let mut fall = HashMap::new();
    let mut entries = Vec::new();
    let put = |m: &mut HashMap<String, (String, String)>, k: &str, v: String, p: &str| {
        m.insert(k.to_string(), (v, p.to_string()));
    };
    for (name, v) in policies {
        let mut affects: Option<String> = None;
        match name.as_str() {
            "DNSOverHTTPS" => {
                if let Some(en) = v.get("Enabled").and_then(Value::as_bool) {
                    let fallback = v.get("Fallback").and_then(Value::as_bool).unwrap_or(true);
                    let mode = match (en, fallback) {
                        (false, _) => "5",
                        (true, false) => "3",
                        (true, true) => "2",
                    };
                    put(&mut over, "network.trr.mode", mode.into(), "DNSOverHTTPS");
                    affects = Some("network.trr.mode".into());
                }
                if let Some(u) = v.get("ProviderURL").and_then(Value::as_str) {
                    put(&mut over, "network.trr.uri", u.into(), "DNSOverHTTPS");
                }
            }
            "Cookies" => {
                let beh = v.get("Behavior").and_then(Value::as_str).and_then(|b| {
                    Some(match b {
                        "accept" => "0",
                        "reject-foreign" => "1",
                        "reject" => "2",
                        "limit-foreign" => "3",
                        "reject-tracker" => "4",
                        "reject-tracker-and-partition-foreign" => "5",
                        _ => return None,
                    })
                });
                if let Some(b) = beh {
                    put(
                        &mut over,
                        "network.cookie.cookieBehavior",
                        b.into(),
                        "Cookies",
                    );
                    affects = Some("network.cookie.cookieBehavior".into());
                }
            }
            "Proxy" => {
                let t = v.get("Mode").and_then(Value::as_str).and_then(|m| {
                    Some(match m {
                        "none" => "0",
                        "manual" => "1",
                        "autoConfig" => "2",
                        "autoDetect" => "4",
                        "system" => "5",
                        _ => return None,
                    })
                });
                if let Some(t) = t {
                    put(&mut over, "network.proxy.type", t.into(), "Proxy");
                    affects = Some("network.proxy.type".into());
                }
            }
            "EnableTrackingProtection" => {
                for (field, key) in [
                    ("Value", "privacy.trackingprotection.enabled"),
                    (
                        "Cryptomining",
                        "privacy.trackingprotection.cryptomining.enabled",
                    ),
                    (
                        "Fingerprinting",
                        "privacy.trackingprotection.fingerprinting.enabled",
                    ),
                    (
                        "EmailTracking",
                        "privacy.trackingprotection.emailtracking.enabled",
                    ),
                ] {
                    if let Some(b) = v.get(field).and_then(Value::as_bool) {
                        put(&mut over, key, b.to_string(), "EnableTrackingProtection");
                        affects.get_or_insert_with(|| key.to_string());
                    }
                }
                if let Some(c) = v.get("Category").and_then(Value::as_str) {
                    put(
                        &mut over,
                        "browser.contentblocking.category",
                        c.into(),
                        "EnableTrackingProtection",
                    );
                }
            }
            "DisableTelemetry" => {
                if v.as_bool() == Some(true) {
                    put(
                        &mut over,
                        "datareporting.healthreport.uploadEnabled",
                        "false".into(),
                        "DisableTelemetry",
                    );
                    affects = Some("datareporting.healthreport.uploadEnabled".into());
                }
            }
            "Preferences" => {
                if let Some(obj) = v.as_object() {
                    for (k, pv) in obj {
                        let (val, status) = match pv {
                            Value::Object(o) => (
                                o.get("Value").cloned(),
                                o.get("Status").and_then(Value::as_str).unwrap_or("default"),
                            ),
                            // Legacy form: a plain value is locked.
                            other => (Some(other.clone()), "locked"),
                        };
                        let Some(val) = val else { continue };
                        let p = format!("Preferences ({k})");
                        match status {
                            "clear" => {}
                            "default" => put(&mut fall, k, scalar(&val), &p),
                            _ => put(&mut over, k, scalar(&val), &p),
                        }
                    }
                }
            }
            _ => {}
        }
        entries.push(PolicyEntry {
            name: name.clone(),
            scope: "policies_json".into(),
            affects,
        });
    }
    (over, fall, entries)
}

/// Firefox install directory (the one holding `distribution/`) from the
/// profile's `compatibility.ini`.
pub fn firefox_install_dir(compat_ini: &str) -> Option<PathBuf> {
    let app = compat_ini
        .lines()
        .find_map(|l| l.trim().strip_prefix("LastAppDir="))?;
    let p = PathBuf::from(app.trim());
    // LastAppDir points at `<install>/browser`.
    if p.file_name().is_some_and(|n| n == "browser") {
        p.parent().map(Path::to_path_buf)
    } else {
        Some(p)
    }
}

/// Load Firefox policies and autoconfig.
pub fn load_firefox(policy_files: &[PathBuf], install_dir: Option<&Path>) -> LoadedPolicies {
    let mut out = LoadedPolicies::default();
    let mut files: Vec<PathBuf> = policy_files.to_vec();
    if let Some(dir) = install_dir {
        files.push(dir.join("distribution/policies.json"));
    }
    let mut over: HashMap<String, (String, String)> = HashMap::new();
    let mut fall: HashMap<String, (String, String)> = HashMap::new();
    for f in &files {
        let label = f.display().to_string();
        out.report.checked.push(label.clone());
        let (v, status) = load_json(f, &label);
        if matches!(status, SourceStatus::Missing { .. }) {
            continue;
        }
        let mut entries = 0;
        if let Some(pol) = v
            .as_ref()
            .and_then(|v| v.get("policies"))
            .and_then(Value::as_object)
        {
            entries = pol.len();
            let (o, fb, e) = firefox_policy_prefs(pol);
            // Earlier files (system-wide /etc) take precedence.
            for (k, v) in o {
                over.entry(k).or_insert(v);
            }
            for (k, v) in fb {
                fall.entry(k).or_insert(v);
            }
            for entry in e {
                if !out.report.policies.iter().any(|p| p.name == entry.name) {
                    out.report.policies.push(entry);
                }
            }
        }
        out.report.sources.push(PolicySource {
            scope: "policies_json".into(),
            path: label,
            status,
            entries,
        });
    }
    if let Some(dir) = install_dir {
        autoconfig(dir, &mut out, &mut over, &mut fall);
    } else {
        out.report.checked.push(
            "installation directory unknown (no LastAppDir in compatibility.ini); distribution policies and autoconfig not checked"
                .into(),
        );
    }
    let mk = |m: HashMap<String, (String, String)>, kind, source: &str| {
        let names = m.iter().map(|(k, (_, p))| (k.clone(), p.clone())).collect();
        let vals = m.into_iter().map(|(k, (v, _))| (k, v)).collect();
        Layer::flat(kind, source, vals).with_policy_names(names)
    };
    if !over.is_empty() {
        out.layers.push(mk(over, LayerKind::Override, "policy"));
    }
    if !fall.is_empty() {
        out.layers
            .push(mk(fall, LayerKind::Fallback, "policy_recommended"));
    }
    out
}

/// Autoconfig: `defaults/pref/*.js` names a config file via
/// `general.config.filename`; its `lockPref`/`pref` calls win over the
/// profile and `defaultPref` calls change the default.
fn autoconfig(
    dir: &Path,
    out: &mut LoadedPolicies,
    over: &mut HashMap<String, (String, String)>,
    fall: &mut HashMap<String, (String, String)>,
) {
    let mut cfg_name = None;
    let mut obscure = 0i64;
    for f in json_like(&dir.join("defaults/pref")) {
        if let (Some(text), _) = load_text(&f, "") {
            for (_, k, v) in parse_pref_calls(&text) {
                match k.as_str() {
                    "general.config.filename" => cfg_name = Some(v),
                    "general.config.obscure_value" => obscure = v.parse().unwrap_or(0),
                    _ => {}
                }
            }
        }
    }
    let Some(name) = cfg_name else { return };
    if name.contains('/') || name.contains("..") {
        return;
    }
    let path = dir.join(&name);
    let label = path.display().to_string();
    out.report.checked.push(label.clone());
    let (text, mut status) = load_text(&path, &label);
    let mut entries = 0;
    if let Some(text) = text {
        if obscure != 0 {
            status = SourceStatus::Invalid {
                file: label.clone(),
                error: "obscured autoconfig (general.config.obscure_value != 0) is not decoded"
                    .into(),
            };
        } else {
            for (func, k, v) in parse_pref_calls(&text) {
                entries += 1;
                let p = format!("{func} in {name}");
                match func.as_str() {
                    "defaultPref" => {
                        fall.entry(k).or_insert((v, p));
                    }
                    "lockPref" | "pref" => {
                        over.entry(k).or_insert((v, p));
                    }
                    _ => {}
                }
            }
        }
    }
    out.report.sources.push(PolicySource {
        scope: "autoconfig".into(),
        path: label,
        status,
        entries,
    });
}

fn json_like(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "js"))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    #[test]
    fn chromium_managed_and_recommended() {
        let d = TempDir::new().unwrap();
        let root = d.path().join("etc/chromium/policies");
        fs::create_dir_all(root.join("managed")).unwrap();
        fs::create_dir_all(root.join("recommended")).unwrap();
        fs::write(
            root.join("managed/a.json"),
            r#"{"WebRtcIPHandling":"disable_non_proxied_udp","BlockThirdPartyCookies":true,"HomepageLocation":"https://private.example"}"#,
        )
        .unwrap();
        fs::write(root.join("managed/b.json"), "{oops").unwrap();
        fs::write(
            root.join("recommended/r.json"),
            r#"{"DnsOverHttpsMode":"automatic"}"#,
        )
        .unwrap();
        let p = load_chromium(chromium_policy_dirs("helium", d.path()));
        assert_eq!(p.layers.len(), 2);
        assert_eq!(
            p.layers[0].get("profile.cookie_controls_mode").as_deref(),
            Some("1")
        );
        assert!(p
            .report
            .sources
            .iter()
            .any(|s| matches!(s.status, SourceStatus::Invalid { .. })));
        let home = p
            .report
            .policies
            .iter()
            .find(|e| e.name == "HomepageLocation")
            .unwrap();
        assert!(home.affects.is_none());
        let js = serde_json::to_string(&p.report).unwrap();
        assert!(!js.contains("private.example"), "values are not reported");
    }

    #[test]
    fn unknown_browser_policy_location_is_unavailable() {
        let p = load_chromium(chromium_policy_dirs("vivaldi", Path::new("/")));
        assert!(p.report.unavailable.is_some());
        assert!(p.layers.is_empty());
    }

    #[test]
    fn firefox_policy_mapping() {
        let pol = json!({
            "DNSOverHTTPS": {"Enabled": true, "Fallback": false},
            "Cookies": {"Behavior": "reject-tracker-and-partition-foreign"},
            "EnableTrackingProtection": {"Value": true, "Fingerprinting": true},
            "Preferences": {
                "media.peerconnection.ice.default_address_only": {"Value": true, "Status": "locked"},
                "privacy.query_stripping.enabled": {"Value": true, "Status": "default"},
                "x.legacy": 5
            }
        });
        let (o, f, e) = firefox_policy_prefs(pol.as_object().unwrap());
        assert_eq!(o["network.trr.mode"].0, "3");
        assert_eq!(o["network.cookie.cookieBehavior"].0, "5");
        assert_eq!(o["privacy.trackingprotection.enabled"].0, "true");
        assert_eq!(o["media.peerconnection.ice.default_address_only"].0, "true");
        assert_eq!(o["x.legacy"].0, "5");
        assert_eq!(f["privacy.query_stripping.enabled"].0, "true");
        assert_eq!(e.len(), 4);
    }

    #[test]
    fn firefox_install_dir_and_autoconfig() {
        let d = TempDir::new().unwrap();
        let inst = d.path().join("lib/firefox");
        fs::create_dir_all(inst.join("browser")).unwrap();
        fs::create_dir_all(inst.join("defaults/pref")).unwrap();
        fs::create_dir_all(inst.join("distribution")).unwrap();
        fs::write(
            inst.join("defaults/pref/autoconfig.js"),
            "pref(\"general.config.filename\", \"mozilla.cfg\");\npref(\"general.config.obscure_value\", 0);\n",
        )
        .unwrap();
        fs::write(
            inst.join("mozilla.cfg"),
            "// first line\nlockPref(\"network.trr.mode\", 3);\ndefaultPref(\"privacy.globalprivacycontrol.enabled\", true);\n",
        )
        .unwrap();
        fs::write(
            inst.join("distribution/policies.json"),
            r#"{"policies":{"DisableTelemetry":true}}"#,
        )
        .unwrap();
        let ini = format!(
            "[Compatibility]\nLastVersion=128.0_20240101/20240101\nLastAppDir={}\n",
            inst.join("browser").display()
        );
        let dir = firefox_install_dir(&ini).unwrap();
        assert_eq!(dir, inst);
        let p = load_firefox(&[], Some(&dir));
        let over = p
            .layers
            .iter()
            .find(|l| l.kind == LayerKind::Override)
            .unwrap();
        assert_eq!(over.get("network.trr.mode").as_deref(), Some("3"));
        assert_eq!(
            over.get("datareporting.healthreport.uploadEnabled")
                .as_deref(),
            Some("false")
        );
        let fb = p
            .layers
            .iter()
            .find(|l| l.kind == LayerKind::Fallback)
            .unwrap();
        assert_eq!(
            fb.get("privacy.globalprivacycontrol.enabled").as_deref(),
            Some("true")
        );
        assert_eq!(p.report.sources.len(), 2);
    }
}
