pub mod checks;
pub mod chromium;
pub mod extensions;
pub mod firefox;
pub mod policy;
pub mod resolve;
pub mod types;
pub mod version;

use types::{Assessment, ProfileAudit};

/// Plain-language suggestions (kept for `schema_version` 2 consumers).
/// Derived from the evaluated checks; unknown settings are reported as
/// unknown, never as weak.
pub fn suggestions(a: &ProfileAudit) -> Vec<String> {
    let mut s = Vec::new();
    for src in &a.sources {
        if src.is_invalid() {
            s.push(format!(
                "{} could not be used, so settings stored there could not be checked: {}",
                src.file(),
                src.reason()
            ));
        }
    }
    for c in &a.checks {
        if let types::Setting::Unavailable { reason } = &c.setting {
            let msg = format!("{} could not be checked: {reason}", c.title);
            if !s.contains(&msg) {
                s.push(msg);
            }
            continue;
        }
        if matches!(c.assessment, Assessment::Weak | Assessment::Default) {
            if let Some(r) = &c.recommendation {
                if !s.contains(&r.reason) {
                    s.push(r.reason.clone());
                }
            }
        }
    }
    let allowed: u64 = a
        .permissions
        .exceptions
        .iter()
        .filter(|c| c.permission != "cookies")
        .map(|c| c.allowed)
        .sum();
    if allowed > 0 {
        s.push(format!(
            "{allowed} site(s) hold camera/mic/location/notification permission; review them in the browser's site settings."
        ));
    }
    let es = &a.extension_summary;
    if es.high_risk > 0 {
        s.push(format!(
            "{} extension(s) can read all sites and hold sensitive permissions; keep only ones you trust.",
            es.high_risk
        ));
    }
    if es.installed > 0 {
        s.push(format!(
            "{} extension(s) installed; remove any you do not use.",
            es.installed
        ));
    }
    s
}
