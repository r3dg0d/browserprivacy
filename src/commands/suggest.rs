//! `suggest`: hardening changes as a file the user reviews and applies
//! themselves. Nothing is ever applied by this tool, and it refuses to
//! write into browser profile directories.

use crate::audit::engine::{Env, UsageError};
use crate::profile::checks::{chromium_checks, firefox_checks, Ctx};
use crate::profile::resolve::Resolver;
use crate::profile::types::{Assessment, BrowserFamily, Check, NamedValue, SourceStatus};
use crate::util::fsx;
use crate::util::output::OutputOpts;
use anyhow::Result;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    /// Chromium managed policy JSON, or Firefox policies.json
    PoliciesJson,
    /// Firefox user.js
    UserJs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum FamilyArg {
    Chromium,
    Firefox,
}

#[derive(Debug, Clone, clap::Args)]
pub struct SuggestArgs {
    /// Output format
    #[arg(long, value_enum)]
    pub format: Format,
    /// Browser family (needed when no --profile selects one family)
    #[arg(long, value_enum)]
    pub family: Option<FamilyArg>,
    /// Write to this file (0600, atomic) instead of stdout; never inside a browser profile
    #[arg(long, short = 'o')]
    pub output: Option<PathBuf>,
    /// Replace an existing --output file
    #[arg(long)]
    pub force: bool,
    /// Only fix settings that are weaker than the default (skip default-only hardening)
    #[arg(long)]
    pub only_weak: bool,
    /// Ignore discovered profiles and emit the full recommended baseline
    #[arg(long)]
    pub baseline: bool,
    /// DoH template for Chromium 'secure' mode (otherwise 'automatic' is suggested when DoH is off)
    #[arg(long)]
    pub doh_template: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Change {
    pub check_id: String,
    pub title: String,
    pub assessment: Assessment,
    /// Current state per profile (`<profile id>: <summary>`).
    pub current: Vec<String>,
    pub setting: NamedValue,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct SuggestResult {
    pub schema_version: u32,
    pub format: Format,
    pub family: BrowserFamily,
    pub baseline: bool,
    pub profiles: Vec<String>,
    pub changes: Vec<Change>,
    /// The generated file content.
    pub content: String,
    pub install_hints: Vec<String>,
    pub written_to: Option<PathBuf>,
    pub dry_run: bool,
}

fn baseline_checks(family: BrowserFamily) -> Vec<Check> {
    let mut r = Resolver::default();
    for f in ["Preferences", "Local State", "prefs.js"] {
        r.add_status(&SourceStatus::Parsed { file: f.into() });
    }
    let ctx = Ctx {
        r: &r,
        major: None,
        defaults_known: true,
    };
    match family {
        BrowserFamily::Chromium => chromium_checks(&ctx),
        BrowserFamily::Firefox => firefox_checks(&ctx),
    }
}

pub fn collect_changes(
    sets: &[(String, Vec<Check>)],
    family: BrowserFamily,
    only_weak: bool,
) -> Vec<Change> {
    let mut out: Vec<Change> = Vec::new();
    for (pid, checks) in sets {
        for c in checks {
            let wanted = match c.assessment {
                Assessment::Weak => true,
                Assessment::Default | Assessment::Info => !only_weak,
                _ => false,
            };
            let Some(rec) = c.recommendation.as_ref().filter(|_| wanted) else {
                continue;
            };
            let target = match family {
                BrowserFamily::Chromium => rec.chromium_policy.clone(),
                BrowserFamily::Firefox => rec.firefox_pref.clone(),
            };
            let Some(target) = target else { continue };
            let current = format!("{pid}: {}", c.setting.summary());
            match out.iter_mut().find(|x| x.setting.name == target.name) {
                Some(x) => {
                    x.current.push(current);
                    if c.assessment == Assessment::Weak {
                        x.assessment = Assessment::Weak;
                    }
                }
                None => out.push(Change {
                    check_id: c.id.clone(),
                    title: c.title.clone(),
                    assessment: c.assessment,
                    current: vec![current],
                    setting: target,
                    reason: rec.reason.clone(),
                }),
            }
        }
    }
    out
}

fn js_value(v: &Value) -> String {
    match v {
        Value::String(s) => format!("{s:?}"),
        other => other.to_string(),
    }
}

pub fn render(
    format: Format,
    family: BrowserFamily,
    changes: &[Change],
    doh_template: Option<&str>,
) -> Result<String> {
    Ok(match (format, family) {
        (Format::UserJs, BrowserFamily::Chromium) => {
            return Err(UsageError(
                "user-js is a Firefox format; use --format policies-json for Chromium browsers"
                    .into(),
            )
            .into())
        }
        (Format::UserJs, BrowserFamily::Firefox) => {
            let mut s = String::from(
                "// user.js suggested by browserprivacy. Review every line before use.\n\
                 // Copy it into the profile directory while Firefox is closed; it is applied at every start.\n\n",
            );
            for c in changes {
                s.push_str(&format!(
                    "// {} — {}\nuser_pref({:?}, {});\n\n",
                    c.title,
                    c.reason,
                    c.setting.name,
                    js_value(&c.setting.value)
                ));
            }
            s
        }
        (Format::PoliciesJson, BrowserFamily::Chromium) => {
            let mut m: BTreeMap<String, Value> = BTreeMap::new();
            for c in changes {
                m.insert(c.setting.name.clone(), c.setting.value.clone());
            }
            if let Some(t) = doh_template {
                m.insert("DnsOverHttpsMode".into(), json!("secure"));
                m.insert("DnsOverHttpsTemplates".into(), json!(t));
            }
            serde_json::to_string_pretty(&m)? + "\n"
        }
        (Format::PoliciesJson, BrowserFamily::Firefox) => {
            serde_json::to_string_pretty(&json!({ "policies": firefox_policies(changes) }))? + "\n"
        }
    })
}

/// Map preference changes to Firefox policies; prefs without a dedicated
/// policy go to `Preferences` with status `user` (set at every start, the
/// user can still change it during a session).
fn firefox_policies(changes: &[Change]) -> Map<String, Value> {
    let mut p = Map::new();
    let mut etp = Map::new();
    let mut prefs = Map::new();
    for c in changes {
        let v = &c.setting.value;
        match c.setting.name.as_str() {
            "network.trr.mode" => {
                let mode = v.as_i64().unwrap_or(2);
                p.insert(
                    "DNSOverHTTPS".into(),
                    json!({"Enabled": mode == 2 || mode == 3, "Fallback": mode != 3}),
                );
            }
            "network.cookie.cookieBehavior" if v.as_i64() == Some(5) => {
                p.insert(
                    "Cookies".into(),
                    json!({"Behavior": "reject-tracker-and-partition-foreign"}),
                );
            }
            "privacy.trackingprotection.enabled" => {
                etp.insert("Value".into(), v.clone());
            }
            "privacy.trackingprotection.fingerprinting.enabled" => {
                etp.insert("Fingerprinting".into(), v.clone());
            }
            "privacy.trackingprotection.cryptomining.enabled" => {
                etp.insert("Cryptomining".into(), v.clone());
            }
            "datareporting.healthreport.uploadEnabled" if v == &json!(false) => {
                p.insert("DisableTelemetry".into(), json!(true));
            }
            name => {
                prefs.insert(name.into(), json!({"Value": v, "Status": "user"}));
            }
        }
    }
    if !etp.is_empty() {
        p.insert("EnableTrackingProtection".into(), Value::Object(etp));
    }
    if !prefs.is_empty() {
        p.insert("Preferences".into(), Value::Object(prefs));
    }
    p
}

fn install_hints(format: Format, family: BrowserFamily) -> Vec<String> {
    let mut v: Vec<&str> = match (format, family) {
        (Format::PoliciesJson, BrowserFamily::Chromium) => vec![
            "Review the file, then copy it (as root) into the managed policy directory of your browser:",
            "  Chromium, ungoogled-chromium, Helium: /etc/chromium/policies/managed/",
            "  Google Chrome: /etc/opt/chrome/policies/managed/   Brave: /etc/brave/policies/managed/   Edge: /etc/opt/edge/policies/managed/",
            "On NixOS, put the same keys in programs.chromium.extraOpts instead (it generates /etc/chromium/policies/managed/).",
            "Restart the browser and confirm at chrome://policy.",
        ],
        (Format::PoliciesJson, BrowserFamily::Firefox) => vec![
            "Review the file, then install it (as root) as /etc/firefox/policies/policies.json, or as distribution/policies.json in the Firefox installation directory.",
            "This replaces any existing policies.json: merge by hand if you already have one.",
            "On NixOS, put the same keys in programs.firefox.policies instead.",
            "Restart Firefox and confirm at about:policies.",
        ],
        (Format::UserJs, _) => vec![
            "Close Firefox, then copy the file into the profile directory as user.js (append to an existing user.js instead of replacing it).",
            "user.js is re-applied at every start; remove the line again to undo a change.",
        ],
    };
    v.push("browserprivacy never applies changes itself.");
    v.into_iter().map(str::to_string).collect()
}

pub fn run(out: &OutputOpts, env: &Env, args: &SuggestArgs, dry_run: bool) -> Result<()> {
    let family_arg = args.family.map(|f| match f {
        FamilyArg::Chromium => BrowserFamily::Chromium,
        FamilyArg::Firefox => BrowserFamily::Firefox,
    });
    let profiles = if args.baseline {
        vec![]
    } else {
        env.profiles()?
    };
    let family = match family_arg {
        Some(f) => f,
        None if args.format == Format::UserJs => BrowserFamily::Firefox,
        None => {
            let fams: std::collections::BTreeSet<&str> =
                profiles.iter().map(|p| p.family.as_str()).collect();
            match (fams.len(), profiles.first()) {
                (1, Some(p)) => p.family,
                _ => {
                    return Err(UsageError(
                        "choose the browser family with --family chromium|firefox (or select profiles of one family with --profile)"
                            .into(),
                    )
                    .into())
                }
            }
        }
    };
    let selected: Vec<_> = profiles
        .into_iter()
        .filter(|p| p.family == family)
        .collect();
    let baseline = args.baseline || selected.is_empty();
    let sets: Vec<(String, Vec<Check>)> = if baseline {
        vec![("baseline".into(), baseline_checks(family))]
    } else {
        selected
            .iter()
            .map(|p| env.audit(p).map(|a| (p.id.clone(), a.checks)))
            .collect::<Result<_>>()?
    };
    let changes = collect_changes(&sets, family, args.only_weak);
    let content = render(args.format, family, &changes, args.doh_template.as_deref())?;
    let mut written_to = None;
    if let Some(path) = &args.output {
        let target = fsx::canonical_target(path)?;
        let mut forbidden: Vec<PathBuf> = Vec::new();
        for b in env.browsers() {
            forbidden.push(b.root.clone());
            forbidden.extend(b.profiles.into_iter().map(|p| p.path));
        }
        fsx::ensure_outside(&target, &forbidden)?;
        if !dry_run {
            fsx::atomic_write(&target, content.as_bytes(), args.force)?;
            written_to = Some(target);
        }
    }
    let result = SuggestResult {
        schema_version: 1,
        format: args.format,
        family,
        baseline,
        profiles: selected.iter().map(|p| p.id.clone()).collect(),
        changes,
        content,
        install_hints: install_hints(args.format, family),
        written_to,
        dry_run,
    };
    if out.json {
        return out.emit_or_human(&result, String::new);
    }
    if !out.quiet {
        if result.changes.is_empty() {
            eprintln!("No changes to suggest for the selected profile(s).");
        }
        for c in &result.changes {
            eprintln!("# {} → {} = {}", c.title, c.setting.name, c.setting.value);
        }
        match (&result.written_to, &args.output, dry_run) {
            (Some(p), _, _) => eprintln!("Wrote {} (mode 0600).", p.display()),
            (None, Some(p), true) => eprintln!("dry-run: would write {}", p.display()),
            _ => print!("{}", result.content),
        }
        for h in &result.install_hints {
            eprintln!("{h}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_chromium_policies() {
        let checks = baseline_checks(BrowserFamily::Chromium);
        let ch = collect_changes(&[("b".into(), checks)], BrowserFamily::Chromium, false);
        let s = render(Format::PoliciesJson, BrowserFamily::Chromium, &ch, None).unwrap();
        let v: Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["BlockThirdPartyCookies"], json!(true));
        assert_eq!(
            v["WebRtcIPHandling"],
            json!("default_public_interface_only")
        );
        assert_eq!(v["NetworkPredictionOptions"], json!(2));
        assert!(v.get("DnsOverHttpsMode").is_none());
        let s = render(
            Format::PoliciesJson,
            BrowserFamily::Chromium,
            &ch,
            Some("https://doh.example/dns-query"),
        )
        .unwrap();
        assert!(s.contains("\"secure\""));
        assert!(render(Format::UserJs, BrowserFamily::Chromium, &ch, None).is_err());
    }

    #[test]
    fn baseline_firefox_both_formats() {
        let checks = baseline_checks(BrowserFamily::Firefox);
        let ch = collect_changes(&[("b".into(), checks)], BrowserFamily::Firefox, false);
        let js = render(Format::UserJs, BrowserFamily::Firefox, &ch, None).unwrap();
        assert!(js.contains("user_pref(\"network.trr.mode\", 2);"));
        assert!(js.contains("user_pref(\"browser.contentblocking.category\", \"strict\");"));
        let pj = render(Format::PoliciesJson, BrowserFamily::Firefox, &ch, None).unwrap();
        let v: Value = serde_json::from_str(&pj).unwrap();
        assert_eq!(v["policies"]["DNSOverHTTPS"]["Enabled"], json!(true));
        assert_eq!(v["policies"]["DisableTelemetry"], json!(true));
        assert_eq!(
            v["policies"]["Preferences"]["media.peerconnection.ice.default_address_only"]["Status"],
            json!("user")
        );
        // The generated policies round-trip through the policy reader.
        let (o, _, _) =
            crate::profile::policy::firefox_policy_prefs(v["policies"].as_object().unwrap());
        assert_eq!(o["network.trr.mode"].0, "2");
        assert_eq!(o["media.peerconnection.ice.default_address_only"].0, "true");
    }

    #[test]
    fn only_weak_filters_defaults() {
        let checks = baseline_checks(BrowserFamily::Firefox);
        let ch = collect_changes(&[("b".into(), checks)], BrowserFamily::Firefox, true);
        assert!(ch.is_empty(), "baseline has no explicitly weak values");
    }
}
