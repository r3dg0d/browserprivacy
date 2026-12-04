//! End-to-end tests against fake home directories (never the real profiles).

use assert_cmd::Command;
use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use tempfile::TempDir;

struct Fake {
    _dir: TempDir,
    home: std::path::PathBuf,
    sys: std::path::PathBuf,
}

fn write(p: &Path, s: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, s).unwrap();
}

fn fake() -> Fake {
    let dir = TempDir::new().unwrap();
    let home = dir.path().join("home");
    let sys = dir.path().join("sysroot");
    fs::create_dir_all(&sys).unwrap();
    let helium = home.join(".config/net.imput.helium");
    write(&helium.join("Last Version"), "131.0.6778.85\n");
    write(
        &helium.join("Local State"),
        r#"{"dns_over_https":{"mode":"off"}}"#,
    );
    write(
        &helium.join("Default/Preferences"),
        r#"{"webrtc":{"ip_handling_policy":"default"},"profile":{"cookie_controls_mode":0,
            "content_settings":{"exceptions":{"geolocation":{"https://secret-site.example,*":{"setting":1}}}}},
            "extensions":{"settings":{"abcdefghijklmnopabcdefghijklmnop":{"location":1,"from_webstore":true,"state":1,
              "manifest":{"name":"Wide","version":"1.0","manifest_version":3},
              "active_permissions":{"api":["cookies","tabs"],"explicit_host":["<all_urls>","https://bank.example/*"],"scriptable_host":[]}}}}}"#,
    );
    // Separate Helium user-data dirs.
    write(
        &home.join(".config/helium-work/Default/Preferences"),
        r#"{"webrtc":{"ip_handling_policy":"disable_non_proxied_udp"}}"#,
    );
    write(&home.join(".config/helium-work/Local State"), "{}");
    write(&home.join(".config/helium-alt/proxy.pac"), "function x(){}");
    // Firefox.
    let ff = home.join(".mozilla/firefox");
    write(
        &ff.join("profiles.ini"),
        "[Profile0]\nName=default\nIsRelative=1\nPath=t.default\n",
    );
    write(
        &ff.join("t.default/prefs.js"),
        "user_pref(\"network.cookie.cookieBehavior\", 0);\n",
    );
    write(
        &ff.join("t.default/compatibility.ini"),
        "[Compatibility]\nLastVersion=128.0_1/1\n",
    );
    Fake {
        home,
        sys,
        _dir: dir,
    }
}

fn cmd(f: &Fake) -> Command {
    let mut c = Command::cargo_bin("browserprivacy").unwrap();
    c.env_clear()
        .env("HOME", &f.home)
        .env("XDG_CONFIG_HOME", f.home.join(".config"))
        .env("BROWSERPRIVACY_SYSROOT", &f.sys)
        .env("PATH", std::env::var("PATH").unwrap_or_default());
    c
}

fn json(c: &mut Command, code: i32) -> Value {
    let out = c.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(code),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn browsers_lists_derivatives_and_empty_user_data_dirs() {
    let f = fake();
    let v = json(cmd(&f).args(["--json", "browsers"]), 0);
    assert_eq!(v["schema_version"], 1);
    let ids: Vec<&str> = v["browsers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["id"].as_str().unwrap())
        .collect();
    for want in ["helium", "helium-work", "helium-alt", "firefox"] {
        assert!(ids.contains(&want), "{want} in {ids:?}");
    }
    let helium = v["browsers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["id"] == "helium")
        .unwrap();
    assert_eq!(helium["version"]["engine_major"], 131);
}

#[test]
fn audit_json_stays_an_array_of_schema_2() {
    let f = fake();
    let v = json(cmd(&f).args(["--json", "audit"]), 0);
    let arr = v.as_array().unwrap();
    assert_eq!(arr.len(), 3);
    for a in arr {
        assert_eq!(a["schema_version"], 2);
        for k in [
            "webrtc",
            "doh",
            "proxy",
            "cookie_policy",
            "third_party_cookies",
        ] {
            assert!(a[k]["state"].is_string(), "{k}");
        }
    }
    let text = v.to_string();
    assert!(!text.contains("secret-site.example"), "sites redacted");
    assert!(!text.contains("bank.example"), "extension hosts redacted");
    let shown = json(cmd(&f).args(["--json", "--show-sites", "audit"]), 0).to_string();
    assert!(shown.contains("secret-site.example") && shown.contains("bank.example"));
}

#[test]
fn managed_policy_shows_as_policy_source() {
    let f = fake();
    write(
        &f.sys.join("etc/chromium/policies/managed/hardening.json"),
        r#"{"DnsOverHttpsMode":"secure","BlockThirdPartyCookies":true}"#,
    );
    let v = json(
        cmd(&f).args(["--json", "--profile", "helium/Default", "audit"]),
        0,
    );
    let a = &v[0];
    assert_eq!(a["doh"]["source"], "policy");
    assert_eq!(a["doh"]["policy"], "DnsOverHttpsMode");
    assert_eq!(a["doh"]["overridden_value"], "off");
    assert_eq!(a["third_party_cookies"]["value"], "1");
    assert_eq!(a["policies"]["policies"].as_array().unwrap().len(), 2);
}

#[test]
fn report_is_privsec_report_v1_and_exit_3_on_attention() {
    let f = fake();
    let v = json(cmd(&f).args(["--json", "report"]), 3);
    assert_eq!(v["schema"], "privsec.report/v1");
    assert_eq!(v["tool"], "browserprivacy");
    assert!(v["operation"]["id"].is_string());
    let findings = v["findings"].as_array().unwrap();
    assert!(findings
        .iter()
        .any(|f| f["id"] == "browser.cookies.behavior:firefox/t.default"
            && f["severity"] == "attention_recommended"));
    assert!(findings
        .iter()
        .any(|f| f["area"] == "extensions" && f["severity"] == "attention_recommended"));
    assert_eq!(v["profiles"].as_array().unwrap().len(), 3);
    assert!(!v.to_string().contains("secret-site.example"));
}

#[test]
fn compare_two_helium_dirs() {
    let f = fake();
    let v = json(
        cmd(&f).args(["--json", "compare", "helium/Default", "helium-work/Default"]),
        0,
    );
    assert_eq!(v["schema_version"], 1);
    let w = v["settings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "webrtc.ip_handling")
        .unwrap();
    assert_eq!(w["differs"], true);
    assert_eq!(v["extensions"]["only_a"].as_array().unwrap().len(), 1);
}

#[test]
fn usage_errors_exit_2() {
    let f = fake();
    cmd(&f)
        .args(["--profile", "nope", "audit"])
        .assert()
        .code(2);
    cmd(&f)
        .args(["compare", "helium/Default", "x"])
        .assert()
        .code(2);
    cmd(&f)
        .args(["suggest", "--format", "user-js", "--family", "chromium"])
        .assert()
        .code(2);
}

#[test]
fn suggest_writes_reviewable_file_but_never_into_profiles() {
    let f = fake();
    let out = f.home.join("suggested-user.js");
    let v = json(
        cmd(&f).args([
            "--json",
            "--profile",
            "firefox",
            "suggest",
            "--format",
            "user-js",
            "-o",
            out.to_str().unwrap(),
        ]),
        0,
    );
    assert!(v["changes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["setting"]["name"] == "network.cookie.cookieBehavior"));
    let text = fs::read_to_string(&out).unwrap();
    assert!(text.contains("user_pref(\"network.cookie.cookieBehavior\", 5);"));
    assert_eq!(
        fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // Refuses to overwrite without --force.
    cmd(&f)
        .args([
            "suggest",
            "--format",
            "user-js",
            "-o",
            out.to_str().unwrap(),
        ])
        .assert()
        .code(1);
    // Refuses to write into a profile directory.
    let prof = f.home.join(".mozilla/firefox/t.default/user.js");
    cmd(&f)
        .args([
            "suggest",
            "--format",
            "user-js",
            "-o",
            prof.to_str().unwrap(),
        ])
        .assert()
        .code(1);
    assert!(!prof.exists());
    // Dry-run writes nothing.
    let dry = f.home.join("dry.json");
    cmd(&f)
        .args([
            "--dry-run",
            "suggest",
            "--format",
            "policies-json",
            "--family",
            "chromium",
            "-o",
            dry.to_str().unwrap(),
        ])
        .assert()
        .success();
    assert!(!dry.exists());
}

#[test]
fn audit_never_modifies_profiles() {
    let f = fake();
    let snapshot = |root: &Path| -> Vec<(String, Vec<u8>)> {
        let mut v: Vec<_> = walkdir(root);
        v.sort();
        v
    };
    let before = snapshot(&f.home);
    cmd(&f).args(["--json", "report"]).assert().code(3);
    cmd(&f).args(["--json", "audit"]).assert().success();
    assert_eq!(before, snapshot(&f.home));
}

fn walkdir(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push((p.display().to_string(), fs::read(&p).unwrap()));
            }
        }
    }
    out
}
