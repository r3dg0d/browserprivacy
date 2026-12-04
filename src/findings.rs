//! `privsec.report/v1` envelope built from profile audits.

use crate::profile::types::{
    Assessment, ExtensionRisk, ExtensionSummary, ProfileAudit, ProfileRef, Setting, SourceStatus,
    VersionInfo,
};
use chrono::{DateTime, Utc};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Informational,
    AttentionRecommended,
    ConfigurationIssue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Observed,
    Unavailable,
    #[allow(dead_code)]
    Unverified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    pub source: String,
    pub observation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub status: Status,
    pub confidence: Confidence,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Evidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limitation: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub remediation_hints: Vec<String>,
    pub check: String,
    // ---- browserprivacy extensions (additive) ----
    /// Profile id the finding belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Area (`webrtc`, `dns`, `cookies`, `tracking`, `proxy`, `telemetry`,
    /// `extensions`, `permissions`, `policy`, `sources`, `version`).
    pub area: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assessment: Option<Assessment>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Operation {
    pub id: String,
    pub kind: String,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckRun {
    pub name: String,
    pub state: String,
    pub duration_ms: u64,
    pub findings: usize,
}

/// Per-profile summary carried next to the findings (additive field).
#[derive(Debug, Clone, Serialize)]
pub struct ProfileSummary {
    pub profile: ProfileRef,
    pub browser_version: VersionInfo,
    pub hardened: usize,
    pub default: usize,
    pub weak: usize,
    pub unknown: usize,
    pub policies_in_force: usize,
    pub extensions: ExtensionSummary,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub schema: &'static str,
    pub tool: &'static str,
    pub version: &'static str,
    pub operation: Operation,
    pub state: String,
    pub checks: Vec<CheckRun>,
    pub findings: Vec<Finding>,
    pub limitations: Vec<String>,
    pub profiles: Vec<ProfileSummary>,
}

pub const LIMITATIONS: &[&str] = &[
    "Only settings files, policy files and extension manifests are read; values changed in the running browser but not yet written to disk are not seen.",
    "Browser forks (Brave, Helium, LibreWolf, Tor/Mullvad Browser, …) change defaults in code or bundled files that are not read; for them an absent key is reported, not judged.",
    "Firefox site permissions (permissions.sqlite) and cookie contents are never opened.",
    "Extension risk describes breadth of access from permissions, not whether an extension is malicious.",
    "Site names are redacted unless --show-sites is given.",
];

fn setting_source(s: &Setting) -> String {
    match s {
        Setting::Set { source, policy, .. } => match policy {
            Some(p) => format!("{source} ({p})"),
            None => source.clone(),
        },
        Setting::NotSet { .. } => "browser default".into(),
        Setting::Unavailable { .. } => "unavailable".into(),
    }
}

pub fn profile_findings(a: &ProfileAudit) -> Vec<Finding> {
    let pid = &a.profile.id;
    let label = format!("{} / {}", a.profile.browser, a.profile.name);
    let mk = |id: String, area: &str, title: String, severity, status, confidence| Finding {
        id,
        title,
        severity,
        status,
        confidence,
        evidence: vec![],
        limitation: None,
        remediation_hints: vec![],
        check: format!("profile:{pid}"),
        profile: Some(pid.clone()),
        area: area.into(),
        assessment: None,
    };
    let mut out = Vec::new();

    for s in &a.sources {
        if s.is_invalid() {
            let mut f = mk(
                format!("browser.source.{}:{pid}", s.file().replace(' ', "_")),
                "sources",
                format!("{label}: {} could not be used", s.file()),
                Severity::ConfigurationIssue,
                Status::Observed,
                Confidence::High,
            );
            f.evidence.push(Evidence {
                source: s.file().into(),
                observation: s.reason(),
            });
            f.limitation = Some("Settings stored in this file are reported as unavailable.".into());
            out.push(f);
        }
    }

    let v = &a.browser_version;
    let mut f = mk(
        format!("browser.version:{pid}"),
        "version",
        match &v.version {
            Some(ver) => format!("{label}: version {ver}"),
            None => format!("{label}: version unknown"),
        },
        Severity::Informational,
        if v.version.is_some() {
            Status::Observed
        } else {
            Status::Unavailable
        },
        Confidence::High,
    );
    if let Some(src) = &v.source {
        f.evidence.push(Evidence {
            source: src.clone(),
            observation: format!(
                "version {}, engine major {}",
                v.version.as_deref().unwrap_or("?"),
                v.engine_major.map_or("unknown".into(), |m| m.to_string())
            ),
        });
    }
    if let Some(u) = &v.unavailable {
        f.limitation = Some(format!(
            "{u}; version-dependent checks use conservative assumptions"
        ));
    }
    out.push(f);

    for c in &a.checks {
        let (severity, status) = match c.assessment {
            Assessment::Unknown => (Severity::Informational, Status::Unavailable),
            Assessment::Weak => (Severity::AttentionRecommended, Status::Observed),
            _ => (Severity::Informational, Status::Observed),
        };
        let word = match c.assessment {
            Assessment::Hardened => "protective",
            Assessment::Default => "browser default",
            Assessment::Weak => "weak",
            Assessment::Unknown => "unknown",
            Assessment::Info => "noted",
            Assessment::NotApplicable => "not applicable",
        };
        let confidence = match (&c.setting, c.assessment) {
            (_, Assessment::Info) if c.version_note.is_some() => Confidence::Low,
            (Setting::NotSet { .. }, _) => Confidence::Medium,
            _ if c.version_note.is_some() => Confidence::Medium,
            _ => Confidence::High,
        };
        let mut f = mk(
            format!("browser.{}:{pid}", c.id),
            &serde_json::to_value(c.area)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default(),
            format!("{label}: {} — {word}", c.title),
            severity,
            status,
            confidence,
        );
        f.assessment = Some(c.assessment);
        f.evidence.push(Evidence {
            source: setting_source(&c.setting),
            observation: c.setting.summary(),
        });
        f.limitation = c.version_note.clone();
        if let Some(r) = &c.recommendation {
            f.remediation_hints.push(r.reason.clone());
            if let Some(p) = &r.chromium_policy {
                f.remediation_hints
                    .push(format!("Chromium policy {} = {}", p.name, p.value));
            }
            if let Some(p) = &r.firefox_pref {
                f.remediation_hints
                    .push(format!("Firefox pref {} = {}", p.name, p.value));
            }
        }
        out.push(f);
    }

    // Permissions
    match &a.permissions.unavailable {
        Some(r) => {
            let mut f = mk(
                format!("browser.permissions:{pid}"),
                "permissions",
                format!("{label}: site permissions not inspected"),
                Severity::Informational,
                Status::Unavailable,
                Confidence::High,
            );
            f.limitation = Some(r.clone());
            out.push(f);
        }
        None => {
            let allowed: u64 = a
                .permissions
                .exceptions
                .iter()
                .filter(|c| c.permission != "cookies")
                .map(|c| c.allowed)
                .sum();
            let mut f = mk(
                format!("browser.permissions:{pid}"),
                "permissions",
                format!("{label}: {allowed} site(s) granted camera/mic/location/notifications"),
                if allowed > 0 {
                    Severity::AttentionRecommended
                } else {
                    Severity::Informational
                },
                Status::Observed,
                Confidence::High,
            );
            for c in &a.permissions.exceptions {
                f.evidence.push(Evidence {
                    source: "Preferences".into(),
                    observation: format!(
                        "{}: {} allowed, {} blocked, {} ask, {} other",
                        c.permission, c.allowed, c.blocked, c.ask, c.other
                    ),
                });
            }
            if allowed > 0 {
                f.remediation_hints
                    .push("Review site permissions in the browser's site settings.".into());
            }
            out.push(f);
        }
    }

    // Extensions
    let es = &a.extension_summary;
    let mut f = mk(
        format!("browser.extensions:{pid}"),
        "extensions",
        format!(
            "{label}: {} extension(s), {} with access to all sites, {} high-risk",
            es.installed, es.all_sites, es.high_risk
        ),
        Severity::Informational,
        Status::Observed,
        Confidence::High,
    );
    f.evidence.push(Evidence {
        source: "extension manifests".into(),
        observation: format!(
            "{} enabled, {} medium-risk, {} installed by policy, {} unpacked/sideloaded",
            es.enabled, es.medium_risk, es.policy_installed, es.unpacked_or_sideloaded
        ),
    });
    out.push(f);
    for e in a
        .extensions
        .iter()
        .filter(|e| e.kind != "component" && e.risk == ExtensionRisk::High)
    {
        let mut f = mk(
            format!("browser.extension.{}:{pid}", e.id),
            "extensions",
            format!(
                "{label}: extension {} has broad, sensitive access",
                e.name.as_deref().unwrap_or(&e.id)
            ),
            Severity::AttentionRecommended,
            Status::Observed,
            Confidence::Medium,
        );
        f.evidence.push(Evidence {
            source: format!("{} permissions", e.permissions_source),
            observation: e.risk_reasons.join("; "),
        });
        f.limitation = Some(
            "Based on requested/granted permissions only; says nothing about what the extension does."
                .into(),
        );
        f.remediation_hints
            .push("Keep it only if you trust the developer; remove it otherwise.".into());
        out.push(f);
    }

    // Policies
    let p = &a.policies;
    let mut f = mk(
        format!("browser.policies:{pid}"),
        "policy",
        format!("{label}: {} enterprise policies in force", p.policies.len()),
        Severity::Informational,
        if p.unavailable.is_some() {
            Status::Unavailable
        } else {
            Status::Observed
        },
        Confidence::High,
    );
    for s in &p.sources {
        f.evidence.push(Evidence {
            source: s.path.clone(),
            observation: format!("{} ({} entries)", s.status.reason(), s.entries),
        });
    }
    f.limitation = p.unavailable.clone();
    out.push(f);
    for s in &p.sources {
        if s.status.is_invalid() {
            let mut f = mk(
                format!("browser.policy_file:{pid}:{}", s.path),
                "policy",
                format!("{label}: policy file could not be used"),
                Severity::ConfigurationIssue,
                Status::Observed,
                Confidence::High,
            );
            f.evidence.push(Evidence {
                source: s.path.clone(),
                observation: s.status.reason(),
            });
            out.push(f);
        }
    }
    out
}

pub fn summary(a: &ProfileAudit) -> ProfileSummary {
    let n = |x: Assessment| a.checks.iter().filter(|c| c.assessment == x).count();
    ProfileSummary {
        profile: a.profile.clone(),
        browser_version: a.browser_version.clone(),
        hardened: n(Assessment::Hardened),
        default: n(Assessment::Default),
        weak: n(Assessment::Weak),
        unknown: n(Assessment::Unknown),
        policies_in_force: a.policies.policies.len(),
        extensions: a.extension_summary.clone(),
    }
}

pub fn build(audits: &[ProfileAudit], started: DateTime<Utc>, per_ms: &[u64]) -> Report {
    let finished = Utc::now();
    let mut findings = Vec::new();
    let mut checks = Vec::new();
    for (i, a) in audits.iter().enumerate() {
        let f = profile_findings(a);
        checks.push(CheckRun {
            name: format!("profile:{}", a.profile.id),
            state: "completed".into(),
            duration_ms: per_ms.get(i).copied().unwrap_or(0),
            findings: f.len(),
        });
        findings.extend(f);
    }
    if audits.is_empty() {
        findings.push(Finding {
            id: "browser.no_profiles".into(),
            title: "No browser profiles found".into(),
            severity: Severity::Informational,
            status: Status::Observed,
            confidence: Confidence::Medium,
            evidence: vec![],
            limitation: Some(
                "Only known locations, ~/.config, extra_profile_roots and --user-data-dir are searched."
                    .into(),
            ),
            remediation_hints: vec![],
            check: "discovery".into(),
            profile: None,
            area: "discovery".into(),
            assessment: None,
        });
    }
    let partial = audits.iter().any(|a| {
        a.sources.iter().any(|s| {
            matches!(
                s,
                SourceStatus::Invalid { .. } | SourceStatus::Unreadable { .. }
            )
        })
    });
    Report {
        schema: "privsec.report/v1",
        tool: "browserprivacy",
        version: env!("CARGO_PKG_VERSION"),
        operation: Operation {
            id: format!(
                "browserprivacy-{}-{}",
                started.timestamp_nanos_opt().unwrap_or(0),
                std::process::id()
            ),
            kind: "report".into(),
            started_at: started.to_rfc3339(),
            finished_at: finished.to_rfc3339(),
            duration_ms: (finished - started).num_milliseconds().max(0) as u64,
        },
        state: if partial { "partial" } else { "succeeded" }.into(),
        checks,
        findings,
        limitations: LIMITATIONS.iter().map(|s| s.to_string()).collect(),
        profiles: audits.iter().map(summary).collect(),
    }
}

impl Report {
    pub fn needs_attention(&self) -> bool {
        self.findings
            .iter()
            .any(|f| f.severity != Severity::Informational)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::types::*;

    #[test]
    fn unknown_setting_is_unavailable_never_passing() {
        let mut a = ProfileAudit::new(&ProfileRef {
            id: "x/Default".into(),
            browser: "X".into(),
            name: "Default".into(),
            ..Default::default()
        });
        a.sources = vec![SourceStatus::Invalid {
            file: "Preferences".into(),
            error: "bad".into(),
        }];
        a.checks.push(Check {
            id: "webrtc.ip_handling".into(),
            area: Area::Webrtc,
            title: "WebRTC IP handling".into(),
            setting: Setting::Unavailable {
                reason: "Preferences is not valid: bad".into(),
            },
            assessment: Assessment::Unknown,
            version_note: None,
            recommendation: None,
        });
        let r = build(&[a], Utc::now(), &[1]);
        assert_eq!(r.schema, "privsec.report/v1");
        assert_eq!(r.state, "partial");
        let w = r
            .findings
            .iter()
            .find(|f| f.id == "browser.webrtc.ip_handling:x/Default")
            .unwrap();
        assert_eq!(w.status, Status::Unavailable);
        assert!(r
            .findings
            .iter()
            .any(|f| f.severity == Severity::ConfigurationIssue));
        assert!(r.needs_attention());
        let v = serde_json::to_value(&r).unwrap();
        for k in [
            "schema",
            "tool",
            "version",
            "operation",
            "state",
            "findings",
            "limitations",
        ] {
            assert!(v.get(k).is_some(), "{k}");
        }
    }
}
