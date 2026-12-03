use crate::audit::engine::audit_all;
use crate::util::config::AppConfig;
use crate::util::output::OutputOpts;
use anyhow::Result;

pub fn run(
    out: &OutputOpts,
    cfg: &AppConfig,
    dry_run: bool,
    opts: crate::profile::types::AuditOptions,
) -> Result<()> {
    if dry_run {
        let profiles = crate::audit::engine::list_profiles(cfg);
        out.emit_or_human(&profiles, || {
            format!(
                "dry-run: would audit {} profile(s) (read-only)\n",
                profiles.len()
            )
        })?;
        return Ok(());
    }
    let audits = audit_all(cfg, opts)?;
    out.print_verbose(&format!("audited {} profiles", audits.len()));
    out.emit_or_human(&audits, || format_human(&audits))?;
    Ok(())
}

fn stats(s: &Option<crate::profile::types::DirStats>) -> String {
    match s {
        Some(d) => format!("{} file(s), {} KiB", d.files, d.bytes / 1024),
        None => "none".into(),
    }
}

pub fn format_human(audits: &[crate::profile::types::ProfileAudit]) -> String {
    let mut s = String::new();
    if audits.is_empty() {
        s.push_str("No browser profiles found.\n");
        return s;
    }
    for a in audits {
        s.push_str(&format!(
            "=== {} / {} ({:?}) ===\n{}\n",
            a.profile.browser,
            a.profile.name,
            a.profile.family,
            a.profile.path.display()
        ));
        for src in &a.sources {
            if !src.is_parsed() {
                s.push_str(&format!("  ! {}\n", src.reason()));
            }
        }
        s.push_str(&format!("  WebRTC:      {}\n", a.webrtc.summary()));
        s.push_str(&format!("  Secure DNS:  {}\n", a.doh.summary()));
        s.push_str(&format!("  Proxy:       {}\n", a.proxy.summary()));
        s.push_str(&format!("  Cookies:     {}\n", a.cookie_policy.summary()));
        if a.third_party_cookies != a.cookie_policy {
            s.push_str(&format!(
                "  3P cookies:  {}\n",
                a.third_party_cookies.summary()
            ));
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
        s.push_str(&format!("  Extensions: {}\n", a.extensions.len()));
        for e in a.extensions.iter().take(30) {
            let name = e.name.as_deref().unwrap_or("?");
            let ver = e.version.as_deref().unwrap_or("?");
            let en = e
                .enabled
                .map(|b| if b { "on" } else { "off" })
                .unwrap_or("?");
            s.push_str(&format!("    - {name} ({}) v{ver} [{en}]\n", e.id));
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
