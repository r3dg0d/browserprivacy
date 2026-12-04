use crate::audit::engine::Env;
use crate::profile::types::{Assessment, DirStats, ProfileAudit};
use crate::util::output::OutputOpts;
use anyhow::Result;

/// `audit`: JSON array of `ProfileAudit` (schema_version 2). Always exits 0
/// on success; opsec-check treats a non-zero exit as a failure.
pub fn run(out: &OutputOpts, env: &Env, dry_run: bool) -> Result<()> {
    if dry_run {
        let profiles = env.profiles()?;
        out.emit_or_human(&profiles, || {
            format!(
                "dry-run: would audit {} profile(s) (read-only)\n",
                profiles.len()
            )
        })?;
        return Ok(());
    }
    let audits = env.audit_selected()?;
    out.print_verbose(&format!("audited {} profiles", audits.len()));
    out.emit_or_human(&audits, || format_human(&audits))?;
    Ok(())
}

fn stats(s: &Option<DirStats>) -> String {
    match s {
        Some(d) => format!("{} file(s), {} KiB", d.files, d.bytes / 1024),
        None => "none".into(),
    }
}

fn mark(a: Assessment) -> &'static str {
    match a {
        Assessment::Hardened => "ok  ",
        Assessment::Default => "dflt",
        Assessment::Weak => "WEAK",
        Assessment::Unknown => "??  ",
        Assessment::Info => "info",
        Assessment::NotApplicable => "n/a ",
    }
}

pub fn format_human(audits: &[ProfileAudit]) -> String {
    let mut s = String::new();
    if audits.is_empty() {
        s.push_str("No browser profiles found.\n");
        return s;
    }
    for a in audits {
        s.push_str(&format!(
            "=== {} / {} [{}] ===\n{}\n",
            a.profile.browser,
            a.profile.name,
            a.profile.id,
            a.profile.path.display()
        ));
        s.push_str(&format!(
            "  Version:     {}\n",
            match (&a.browser_version.version, &a.browser_version.unavailable) {
                (Some(v), _) => v.clone(),
                (None, Some(u)) => format!("unknown — {u}"),
                _ => "unknown".into(),
            }
        ));
        for src in &a.sources {
            if !src.is_parsed() {
                s.push_str(&format!("  ! {}\n", src.reason()));
            }
        }
        match &a.policies.unavailable {
            Some(u) => s.push_str(&format!("  Policies:    not checked — {u}\n")),
            None => s.push_str(&format!(
                "  Policies:    {} in force ({} file(s))\n",
                a.policies.policies.len(),
                a.policies.sources.len()
            )),
        }
        for src in a.policies.sources.iter().filter(|p| !p.status.is_parsed()) {
            s.push_str(&format!("  ! {}\n", src.status.reason()));
        }
        s.push_str("  Settings:\n");
        for c in &a.checks {
            s.push_str(&format!(
                "    [{}] {:<44} {}\n",
                mark(c.assessment),
                c.title,
                c.setting.summary()
            ));
            if let Some(n) = &c.version_note {
                s.push_str(&format!("           note: {n}\n"));
            }
        }
        s.push_str(&format!(
            "  Storage on disk (not entry counts): local storage {}, IndexedDB {}, service workers {}\n",
            stats(&a.storage.local_storage),
            stats(&a.storage.indexed_db),
            stats(&a.storage.service_worker)
        ));
        match &a.permissions.unavailable {
            Some(r) => s.push_str(&format!("  Permissions: unknown — {r}\n")),
            None => {
                s.push_str("  Permissions:\n");
                for d in &a.permissions.defaults {
                    s.push_str(&format!(
                        "    default {}: {}\n",
                        d.permission,
                        d.setting.summary()
                    ));
                }
                for c in &a.permissions.exceptions {
                    if c.allowed + c.blocked + c.ask + c.other > 0 {
                        s.push_str(&format!(
                            "    {} site exceptions: {} allowed, {} blocked, {} ask, {} other\n",
                            c.permission, c.allowed, c.blocked, c.ask, c.other
                        ));
                    }
                }
                if let Some(sites) = &a.permissions.sites {
                    for p in sites {
                        s.push_str(&format!(
                            "      - {} @ {}: {}\n",
                            p.permission, p.site, p.state
                        ));
                    }
                }
            }
        }
        let es = &a.extension_summary;
        s.push_str(&format!(
            "  Extensions: {} installed ({} all-sites, {} high-risk, {} medium-risk)\n",
            es.installed, es.all_sites, es.high_risk, es.medium_risk
        ));
        for e in a
            .extensions
            .iter()
            .filter(|e| e.kind != "component")
            .take(40)
        {
            let name = e.name.as_deref().unwrap_or("?");
            let ver = e.version.as_deref().unwrap_or("?");
            let en = e
                .enabled
                .map(|b| if b { "on" } else { "off" })
                .unwrap_or("?");
            s.push_str(&format!(
                "    - {name} ({}) v{ver} [{en}] risk={:?} access={:?}\n",
                e.id, e.risk, e.host_access
            ));
        }
        if !a.suggestions.is_empty() {
            s.push_str("  Suggestions:\n");
            for sug in &a.suggestions {
                s.push_str(&format!("    * {sug}\n"));
            }
        }
        for n in &a.notes {
            s.push_str(&format!("  note: {n}\n"));
        }
        s.push('\n');
    }
    s
}
