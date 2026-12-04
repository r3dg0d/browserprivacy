use crate::detect::paths::{discover, home_dir, BrowserInstall, DiscoverOptions};
use crate::profile::chromium::audit_chromium;
use crate::profile::firefox::audit_firefox;
use crate::profile::types::{AuditOptions, BrowserFamily, ProfileAudit, ProfileRef};
use crate::util::config::AppConfig;
use anyhow::Result;
use std::path::PathBuf;

/// A command-line usage problem (exit code 2).
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct UsageError(pub String);

/// Everything a command needs to find and audit profiles.
#[derive(Debug, Clone)]
pub struct Env {
    pub cfg: AppConfig,
    pub cli_roots: Vec<PathBuf>,
    pub selectors: Vec<String>,
    pub opts: AuditOptions,
}

impl Env {
    pub fn browsers(&self) -> Vec<BrowserInstall> {
        discover(&DiscoverOptions {
            home: home_dir(),
            include_flatpak: self.cfg.include_flatpak,
            extra_roots: &self.cfg.extra_profile_roots,
            cli_roots: &self.cli_roots,
            scan_config: self.cfg.scan_config_dir,
        })
    }

    pub fn all_profiles(&self) -> Vec<ProfileRef> {
        self.browsers()
            .into_iter()
            .flat_map(|b| b.profiles)
            .collect()
    }

    /// Profiles matching `--profile` selectors (all when none given).
    pub fn profiles(&self) -> Result<Vec<ProfileRef>> {
        select(&self.all_profiles(), &self.selectors)
    }

    pub fn audit(&self, p: &ProfileRef) -> Result<ProfileAudit> {
        match p.family {
            BrowserFamily::Firefox => audit_firefox(p, &self.opts),
            BrowserFamily::Chromium => audit_chromium(p, &self.opts),
        }
    }

    pub fn audit_selected(&self) -> Result<Vec<ProfileAudit>> {
        self.profiles()?.iter().map(|p| self.audit(p)).collect()
    }
}

/// Does `sel` pick `p`? Accepts a profile id (`helium/Default`), a browser
/// id (`helium`, all its profiles), or the profile directory path.
pub fn matches(p: &ProfileRef, sel: &str) -> bool {
    sel.eq_ignore_ascii_case(&p.id)
        || sel.eq_ignore_ascii_case(&p.browser_id)
        || p.path.as_path() == std::path::Path::new(sel)
}

pub fn select(all: &[ProfileRef], selectors: &[String]) -> Result<Vec<ProfileRef>> {
    if selectors.is_empty() {
        return Ok(all.to_vec());
    }
    let mut out: Vec<ProfileRef> = Vec::new();
    for s in selectors {
        let hits: Vec<&ProfileRef> = all.iter().filter(|p| matches(p, s)).collect();
        if hits.is_empty() {
            return Err(UsageError(format!(
                "no profile matches '{s}' (see `browserprivacy list-profiles` for ids)"
            ))
            .into());
        }
        for h in hits {
            if !out.iter().any(|o| o.id == h.id) {
                out.push(h.clone());
            }
        }
    }
    Ok(out)
}

/// Exactly one profile for `sel`.
pub fn select_one(all: &[ProfileRef], sel: &str) -> Result<ProfileRef> {
    let hits: Vec<&ProfileRef> = all.iter().filter(|p| matches(p, sel)).collect();
    match hits.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(UsageError(format!(
            "no profile matches '{sel}' (see `browserprivacy list-profiles` for ids)"
        ))
        .into()),
        many => Err(UsageError(format!(
            "'{sel}' matches {} profiles; use a profile id such as '{}'",
            many.len(),
            many[0].id
        ))
        .into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(id: &str) -> ProfileRef {
        let (b, n) = id.split_once('/').unwrap();
        ProfileRef {
            id: id.into(),
            browser_id: b.into(),
            name: n.into(),
            path: PathBuf::from(format!("/x/{id}")),
            ..Default::default()
        }
    }

    #[test]
    fn selectors() {
        let all = vec![
            p("helium/Default"),
            p("helium/Profile 1"),
            p("firefox/a.default"),
        ];
        assert_eq!(select(&all, &["helium".into()]).unwrap().len(), 2);
        assert_eq!(select(&all, &["Helium/default".into()]).unwrap().len(), 1);
        assert_eq!(
            select(&all, &["/x/firefox/a.default".into()])
                .unwrap()
                .len(),
            1
        );
        assert!(select(&all, &["nope".into()]).is_err());
        assert!(select_one(&all, "helium").is_err());
        assert_eq!(select_one(&all, "firefox").unwrap().name, "a.default");
    }
}
