use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Configuration (`~/.config/browserprivacy/config.toml`).
///
/// Simple `key = value` lines (a JSON object is also accepted):
/// `include_flatpak`, `scan_config_dir`, `extra_profile_roots` (repeatable)
/// and `system_root`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub include_flatpak: bool,
    /// Look for Chromium user-data dirs under `~/.config` that are not in
    /// the built-in list (e.g. `--user-data-dir` copies of Helium).
    pub scan_config_dir: bool,
    pub extra_profile_roots: Vec<String>,
    /// Prefix for system policy paths (`/etc/...`). Default `/`.
    pub system_root: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            include_flatpak: true,
            scan_config_dir: true,
            extra_profile_roots: vec![],
            system_root: "/".into(),
        }
    }
}

fn truthy(v: &str) -> bool {
    v == "true" || v == "1"
}

impl AppConfig {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        if raw.trim_start().starts_with('{') {
            return serde_json::from_str(&raw)
                .with_context(|| format!("parsing config {}", path.display()));
        }
        let mut cfg = Self::default();
        for line in raw.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let k = k.trim();
            let v = v.trim().trim_matches('"').trim_matches('\'');
            match k {
                "include_flatpak" => cfg.include_flatpak = truthy(v),
                "scan_config_dir" => cfg.scan_config_dir = truthy(v),
                "extra_profile_roots" => cfg.extra_profile_roots.push(v.to_string()),
                "system_root" => cfg.system_root = v.to_string(),
                _ => {}
            }
        }
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_keys() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("c.toml");
        fs::write(
            &p,
            "include_flatpak = false\nscan_config_dir = 0\nextra_profile_roots = \"~/a\"\nextra_profile_roots = '/b'\nsystem_root = \"/tmp/x\"\n",
        )
        .unwrap();
        let c = AppConfig::load(Some(&p)).unwrap();
        assert!(!c.include_flatpak && !c.scan_config_dir);
        assert_eq!(c.extra_profile_roots, vec!["~/a", "/b"]);
        assert_eq!(c.system_root, "/tmp/x");
        assert!(
            AppConfig::load(Some(&d.path().join("none")))
                .unwrap()
                .include_flatpak
        );
    }
}
