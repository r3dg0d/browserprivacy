use crate::audit::engine::Env;
use crate::commands::audit::format_human;
use crate::findings::{build, Severity};
use crate::util::output::OutputOpts;
use anyhow::Result;
use chrono::Utc;
use std::time::Instant;

/// `report`: `privsec.report/v1` envelope. Returns true when a finding
/// needs attention (exit code 3).
pub fn run(out: &OutputOpts, env: &Env, dry_run: bool) -> Result<bool> {
    let started = Utc::now();
    let profiles = env.profiles()?;
    if dry_run {
        let ids: Vec<&str> = profiles.iter().map(|p| p.id.as_str()).collect();
        out.emit_or_human(
            &serde_json::json!({"schema_version": 1, "dry_run": true, "would_audit": ids}),
            || {
                format!(
                    "dry-run: would audit {} profile(s) read-only and print a report\n",
                    ids.len()
                )
            },
        )?;
        return Ok(false);
    }
    let mut audits = Vec::new();
    let mut ms = Vec::new();
    for p in &profiles {
        let t = Instant::now();
        audits.push(env.audit(p)?);
        ms.push(t.elapsed().as_millis() as u64);
    }
    let report = build(&audits, started, &ms);
    out.emit_or_human(&report, || {
        let mut s = format!(
            "browserprivacy report ({})\nRead-only audit; passwords, cookies and tokens are never read.\n\n",
            report.operation.finished_at
        );
        s.push_str(&format_human(&audits));
        let attention: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.severity != Severity::Informational)
            .collect();
        s.push_str(&format!("=== {} finding(s) need attention ===\n", attention.len()));
        for f in attention {
            s.push_str(&format!("* {}\n", f.title));
            for h in f.remediation_hints.iter().take(1) {
                s.push_str(&format!("    → {h}\n"));
            }
        }
        s.push_str("\nLimitations:\n");
        for l in &report.limitations {
            s.push_str(&format!("  - {l}\n"));
        }
        s
    })?;
    Ok(report.needs_attention())
}
