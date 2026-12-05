use crate::audit::engine::Env;
use crate::detect::paths::BrowserInstall;
use crate::profile::types::{BrowserFamily, VersionInfo};
use crate::profile::{policy, version};
use crate::util::output::OutputOpts;
use anyhow::Result;
use serde::Serialize;
use std::path::PathBuf;

#[derive(Serialize)]
struct ProfileItem {
    id: String,
    name: String,
    path: PathBuf,
}

#[derive(Serialize)]
struct BrowserItem {
    id: String,
    label: String,
    family: BrowserFamily,
    root: PathBuf,
    origin: String,
    version: VersionInfo,
    /// Chromium policy directories / Firefox policy files looked at
    /// (Firefox: system file only; the per-install file is per profile).
    policy_locations: Option<Vec<PathBuf>>,
    profile_count: usize,
    profiles: Vec<ProfileItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
}

#[derive(Serialize)]
struct BrowsersResult {
    schema_version: u32,
    count: usize,
    browsers: Vec<BrowserItem>,
}

fn item(b: BrowserInstall, env: &Env) -> BrowserItem {
    let (version, policy_locations) = match b.family {
        BrowserFamily::Chromium => (
            version::chromium(&b.root, None),
            policy::chromium_policy_dirs(&b.id, &env.opts.sysroot),
        ),
        BrowserFamily::Firefox => (
            b.profiles
                .first()
                .map(|p| version::firefox(&p.path).0)
                .unwrap_or_else(|| VersionInfo {
                    unavailable: Some("no profile to read compatibility.ini from".into()),
                    ..Default::default()
                }),
            Some(if crate::profile::firefox::defaults_known(&b.id) {
                vec![env.opts.sysroot.join("etc/firefox/policies/policies.json")]
            } else {
                vec![]
            }),
        ),
    };
    BrowserItem {
        profile_count: b.profiles.len(),
        profiles: b
            .profiles
            .into_iter()
            .map(|p| ProfileItem {
                id: p.id,
                name: p.name,
                path: p.path,
            })
            .collect(),
        id: b.id,
        label: b.label,
        family: b.family,
        root: b.root,
        origin: b.origin,
        version,
        policy_locations,
        note: b.note,
    }
}

pub fn run(out: &OutputOpts, env: &Env) -> Result<()> {
    let items: Vec<BrowserItem> = env.browsers().into_iter().map(|b| item(b, env)).collect();
    let r = BrowsersResult {
        schema_version: 1,
        count: items.len(),
        browsers: items,
    };
    out.emit_or_human(&r, || {
        let mut s = format!("Found {} browser installation(s):\n", r.count);
        for b in &r.browsers {
            s.push_str(&format!(
                "  {:<20} {} [{}] v{} — {} profile(s) — {}\n",
                b.id,
                b.label,
                b.family.as_str(),
                b.version.version.as_deref().unwrap_or("?"),
                b.profile_count,
                b.root.display()
            ));
            if let Some(n) = &b.note {
                s.push_str(&format!("      note: {n}\n"));
            }
        }
        s
    })
}
