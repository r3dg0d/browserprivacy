use crate::audit::engine::Env;
use crate::util::output::OutputOpts;
use anyhow::Result;
use serde::Serialize;

#[derive(Serialize)]
struct ListResult {
    schema_version: u32,
    count: usize,
    profiles: Vec<crate::profile::types::ProfileRef>,
}

pub fn run(out: &OutputOpts, env: &Env) -> Result<()> {
    let profiles = env.profiles()?;
    let result = ListResult {
        schema_version: 2,
        count: profiles.len(),
        profiles: profiles.clone(),
    };
    out.emit_or_human(&result, || {
        let mut s = format!("Found {} profile(s):\n", result.count);
        for p in &profiles {
            s.push_str(&format!(
                "  {:<32} [{}] {} — {}\n",
                p.id,
                p.family.as_str(),
                p.browser,
                p.path.display()
            ));
        }
        if profiles.is_empty() {
            s.push_str("  (none — see `browserprivacy browsers`, or pass --user-data-dir)\n");
        }
        s
    })?;
    Ok(())
}
