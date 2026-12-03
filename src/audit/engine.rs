use crate::detect::paths::discover_profiles;
use crate::profile::chromium::audit_chromium;
use crate::profile::firefox::audit_firefox;
use crate::profile::types::{AuditOptions, BrowserFamily, ProfileAudit, ProfileRef};
use crate::util::config::AppConfig;
use anyhow::Result;

pub fn list_profiles(cfg: &AppConfig) -> Vec<ProfileRef> {
    discover_profiles(cfg.include_flatpak, &cfg.extra_profile_roots)
}

pub fn audit_all(cfg: &AppConfig, opts: AuditOptions) -> Result<Vec<ProfileAudit>> {
    let profiles = list_profiles(cfg);
    let mut out = Vec::new();
    for p in profiles {
        match p.family {
            BrowserFamily::Firefox => out.push(audit_firefox(&p, opts)?),
            BrowserFamily::Chromium => out.push(audit_chromium(&p, opts)?),
        }
    }
    Ok(out)
}
