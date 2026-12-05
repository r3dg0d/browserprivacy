use crate::audit::engine::{select_one, Env};
use crate::profile::types::{Assessment, ProfileAudit, ProfileRef, Setting};
use crate::util::output::OutputOpts;
use anyhow::Result;
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Serialize, Clone)]
pub struct Side {
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub source: String,
    pub assessment: Option<Assessment>,
}

#[derive(Serialize)]
pub struct SettingDiff {
    pub id: String,
    pub title: String,
    pub a: Option<Side>,
    pub b: Option<Side>,
    pub differs: bool,
}

#[derive(Serialize)]
pub struct ExtRef {
    pub id: String,
    pub name: Option<String>,
}

#[derive(Serialize)]
pub struct ExtDiff {
    pub only_a: Vec<ExtRef>,
    pub only_b: Vec<ExtRef>,
    pub common: usize,
}

#[derive(Serialize)]
pub struct Comparison {
    pub schema_version: u32,
    pub a: ProfileRef,
    pub b: ProfileRef,
    pub same_family: bool,
    pub differences: usize,
    pub settings: Vec<SettingDiff>,
    pub extensions: ExtDiff,
    pub policies_in_force: (usize, usize),
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

fn side(a: &ProfileAudit, id: &str) -> Option<Side> {
    let c = a.check(id)?;
    let (key, value, source) = match &c.setting {
        Setting::Set {
            key, value, source, ..
        } => (Some(key.clone()), Some(value.clone()), source.clone()),
        Setting::NotSet { key, default } => {
            (Some(key.clone()), None, format!("default: {default}"))
        }
        Setting::Unavailable { reason } => (None, None, reason.clone()),
    };
    Some(Side {
        state: c.setting.state(),
        key,
        value,
        source,
        assessment: Some(c.assessment),
    })
}

pub fn compare(a: &ProfileAudit, b: &ProfileAudit) -> Comparison {
    let same_family = a.profile.family == b.profile.family;
    let mut ids: Vec<(String, String)> = Vec::new();
    for c in a.checks.iter().chain(b.checks.iter()) {
        if !ids.iter().any(|(i, _)| *i == c.id) {
            ids.push((c.id.clone(), c.title.clone()));
        }
    }
    let settings: Vec<SettingDiff> = ids
        .into_iter()
        .map(|(id, title)| {
            let sa = side(a, &id);
            let sb = side(b, &id);
            let differs = match (&sa, &sb) {
                (Some(x), Some(y)) => {
                    x.assessment != y.assessment
                        || (same_family && (x.state != y.state || x.value != y.value))
                }
                _ => true,
            };
            SettingDiff {
                id,
                title,
                a: sa,
                b: sb,
                differs,
            }
        })
        .collect();
    let ea: BTreeSet<&str> = a
        .extensions
        .iter()
        .filter(|e| e.kind != "component")
        .map(|e| e.id.as_str())
        .collect();
    let eb: BTreeSet<&str> = b
        .extensions
        .iter()
        .filter(|e| e.kind != "component")
        .map(|e| e.id.as_str())
        .collect();
    let pick = |audit: &ProfileAudit, ids: Vec<&&str>| -> Vec<ExtRef> {
        ids.into_iter()
            .map(|id| ExtRef {
                id: id.to_string(),
                name: audit
                    .extensions
                    .iter()
                    .find(|e| e.id == **id)
                    .and_then(|e| e.name.clone()),
            })
            .collect()
    };
    let extensions = ExtDiff {
        only_a: pick(a, ea.difference(&eb).collect()),
        only_b: pick(b, eb.difference(&ea).collect()),
        common: ea.intersection(&eb).count(),
    };
    Comparison {
        schema_version: 1,
        same_family,
        differences: settings.iter().filter(|s| s.differs).count(),
        settings,
        extensions,
        policies_in_force: (a.policies.policies.len(), b.policies.policies.len()),
        note: (!same_family).then(|| {
            "Different browser families use different keys; settings are compared by assessment only.".into()
        }),
        a: a.profile.clone(),
        b: b.profile.clone(),
    }
}

pub fn run(out: &OutputOpts, env: &Env, sel_a: &str, sel_b: &str) -> Result<()> {
    let all = env.all_profiles();
    let pa = select_one(&all, sel_a)?;
    let pb = select_one(&all, sel_b)?;
    let (a, b) = (env.audit(&pa)?, env.audit(&pb)?);
    let c = compare(&a, &b);
    out.emit_or_human(&c, || {
        let fmt = |s: &Option<Side>| match s {
            Some(s) => format!(
                "{} {}",
                s.value.as_deref().unwrap_or(s.state),
                s.assessment
                    .map(|a| format!("({a:?})").to_lowercase())
                    .unwrap_or_default()
            ),
            None => "—".into(),
        };
        let mut s = format!(
            "Comparing {} (A) with {} (B): {} difference(s)\n",
            c.a.id, c.b.id, c.differences
        );
        if let Some(n) = &c.note {
            s.push_str(&format!("note: {n}\n"));
        }
        for d in c.settings.iter().filter(|d| d.differs) {
            s.push_str(&format!(
                "  {:<44} A: {:<28} B: {}\n",
                d.title,
                fmt(&d.a),
                fmt(&d.b)
            ));
        }
        s.push_str(&format!(
            "Extensions: {} only in A, {} only in B, {} in both\n",
            c.extensions.only_a.len(),
            c.extensions.only_b.len(),
            c.extensions.common
        ));
        s
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::types::*;

    fn audit(id: &str, v: &str, ext: &[&str]) -> ProfileAudit {
        let mut a = ProfileAudit::new(&ProfileRef {
            id: id.into(),
            family: BrowserFamily::Chromium,
            ..Default::default()
        });
        a.checks.push(Check {
            id: "webrtc.ip_handling".into(),
            area: Area::Webrtc,
            title: "WebRTC".into(),
            setting: Setting::set("webrtc.ip_handling_policy", v, "Preferences", None),
            assessment: if v == "default" {
                Assessment::Default
            } else {
                Assessment::Hardened
            },
            version_note: None,
            recommendation: None,
        });
        a.extensions = ext
            .iter()
            .map(|e| ExtensionInfo {
                id: e.to_string(),
                kind: "extension".into(),
                ..Default::default()
            })
            .collect();
        a
    }

    #[test]
    fn diffs_settings_and_extensions() {
        let a = audit("x/A", "default", &["e1", "e2"]);
        let b = audit("x/B", "disable_non_proxied_udp", &["e2", "e3"]);
        let c = compare(&a, &b);
        assert_eq!(c.differences, 1);
        assert_eq!(c.extensions.common, 1);
        assert_eq!(c.extensions.only_a[0].id, "e1");
        assert_eq!(c.extensions.only_b[0].id, "e3");
        let same = compare(&a, &a);
        assert_eq!(same.differences, 0);
    }
}
