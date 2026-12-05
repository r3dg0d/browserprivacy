//! Layered setting resolution.
//!
//! A browser's effective value for a setting comes from several places:
//! enterprise policy, autoconfig, the profile's own files, recommended
//! policy and finally the built-in default. A [`Resolver`] holds those
//! layers in priority order and turns a key into a [`Setting`] that says
//! which layer decided it.

use super::types::{Setting, SourceStatus};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::Path;

/// Largest settings/policy file that is read (bytes). Larger files are
/// reported as unreadable rather than loaded into memory.
pub const MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// Read a regular file up to `MAX_FILE_BYTES`, never writing anything.
pub fn read_capped(path: &Path) -> std::io::Result<Vec<u8>> {
    let f = fs::File::open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(std::io::Error::other(format!(
            "larger than {} MiB",
            MAX_FILE_BYTES / 1024 / 1024
        )));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    f.take(MAX_FILE_BYTES + 1).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Read and parse a JSON object file, distinguishing missing, unreadable and invalid.
pub fn load_json(path: &Path, label: &str) -> (Option<Value>, SourceStatus) {
    match read_capped(path) {
        Ok(bytes) => match serde_json::from_slice::<Value>(&bytes) {
            Ok(v) if v.is_object() => (Some(v), SourceStatus::Parsed { file: label.into() }),
            Ok(_) => (
                None,
                SourceStatus::Invalid {
                    file: label.into(),
                    error: "top level is not a JSON object".into(),
                },
            ),
            Err(e) => (
                None,
                SourceStatus::Invalid {
                    file: label.into(),
                    error: e.to_string(),
                },
            ),
        },
        Err(e) => (None, io_status(e, label)),
    }
}

/// Read a text file (prefs.js, ini, cfg).
pub fn load_text(path: &Path, label: &str) -> (Option<String>, SourceStatus) {
    match read_capped(path) {
        Ok(b) => (
            Some(String::from_utf8_lossy(&b).into_owned()),
            SourceStatus::Parsed { file: label.into() },
        ),
        Err(e) => (None, io_status(e, label)),
    }
}

pub fn io_status(e: std::io::Error, label: &str) -> SourceStatus {
    if e.kind() == std::io::ErrorKind::NotFound {
        SourceStatus::Missing { file: label.into() }
    } else {
        SourceStatus::Unreadable {
            file: label.into(),
            error: e.to_string(),
        }
    }
}

pub fn json_path<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(v, |cur, part| cur.get(part))
}

pub fn scalar(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerKind {
    /// Wins over the profile (managed policy, autoconfig `lockPref`).
    Override,
    /// A profile file (Preferences, Local State, prefs.js, user.js).
    Profile,
    /// Applies only when the profile does not set the key (recommended
    /// policy, `defaultPref`, Firefox `Preferences` policy with status `default`).
    Fallback,
}

#[derive(Debug, Clone)]
enum Data {
    Json(Value),
    Flat(HashMap<String, String>),
}

#[derive(Debug, Clone)]
pub struct Layer {
    pub kind: LayerKind,
    /// Value written to `Setting::Set.source`.
    pub source: String,
    data: Data,
    /// key -> policy name, for policy layers.
    policy_names: HashMap<String, String>,
}

impl Layer {
    pub fn json(kind: LayerKind, source: &str, v: Value) -> Self {
        Self {
            kind,
            source: source.into(),
            data: Data::Json(v),
            policy_names: HashMap::new(),
        }
    }

    pub fn flat(kind: LayerKind, source: &str, m: HashMap<String, String>) -> Self {
        Self {
            kind,
            source: source.into(),
            data: Data::Flat(m),
            policy_names: HashMap::new(),
        }
    }

    pub fn with_policy_names(mut self, names: HashMap<String, String>) -> Self {
        self.policy_names = names;
        self
    }

    pub fn get(&self, key: &str) -> Option<String> {
        match &self.data {
            Data::Json(v) => json_path(v, key).map(scalar),
            Data::Flat(m) => m.get(key).cloned(),
        }
    }
}

/// Layers in priority order plus the status of every profile file.
#[derive(Debug, Clone, Default)]
pub struct Resolver {
    pub layers: Vec<Layer>,
    pub statuses: HashMap<String, SourceStatus>,
}

pub type Meaning<'a> = &'a dyn Fn(&str) -> Option<String>;

impl Resolver {
    pub fn add_status(&mut self, s: &SourceStatus) {
        self.statuses.insert(s.file().to_string(), s.clone());
    }

    /// Raw value from the highest-priority layer (any kind), if any.
    pub fn raw(&self, key: &str) -> Option<String> {
        self.ordered().find_map(|l| l.get(key))
    }

    fn ordered(&self) -> impl Iterator<Item = &Layer> {
        let pri = |k: LayerKind| match k {
            LayerKind::Override => 0,
            LayerKind::Profile => 1,
            LayerKind::Fallback => 2,
        };
        let mut v: Vec<&Layer> = self.layers.iter().collect();
        v.sort_by_key(|l| pri(l.kind));
        v.into_iter()
    }

    /// Resolve `key`, whose profile value lives in the file labelled `file`.
    pub fn resolve(&self, key: &str, file: &str, default: &str, meaning: Meaning) -> Setting {
        let profile_val = self
            .layers
            .iter()
            .filter(|l| l.kind == LayerKind::Profile)
            .find_map(|l| l.get(key));
        let parsed = self.statuses.get(file).is_some_and(|s| s.is_parsed());
        for layer in self.ordered() {
            if layer.kind == LayerKind::Fallback && !parsed {
                break;
            }
            if let Some(v) = layer.get(key) {
                let is_policy = layer.kind != LayerKind::Profile;
                return Setting::Set {
                    key: key.into(),
                    meaning: meaning(&v),
                    source: layer.source.clone(),
                    policy: if is_policy {
                        layer.policy_names.get(key).cloned()
                    } else {
                        None
                    },
                    overridden_value: if layer.kind == LayerKind::Override {
                        profile_val.clone().filter(|p| *p != v)
                    } else {
                        None
                    },
                    value: v,
                };
            }
        }
        match self.statuses.get(file) {
            Some(s) if s.is_parsed() => Setting::NotSet {
                key: key.into(),
                default: default.into(),
            },
            Some(s) => Setting::Unavailable { reason: s.reason() },
            None => Setting::Unavailable {
                reason: format!("{file} not inspected"),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn none(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn policy_overrides_profile_and_reports_overridden_value() {
        let mut r = Resolver::default();
        r.add_status(&SourceStatus::Parsed {
            file: "Preferences".into(),
        });
        r.layers.push(Layer::json(
            LayerKind::Profile,
            "Preferences",
            json!({"a":{"b":"weak"}}),
        ));
        let mut names = HashMap::new();
        names.insert("a.b".to_string(), "PolicyAB".to_string());
        r.layers.push(
            Layer::flat(
                LayerKind::Override,
                "policy",
                HashMap::from([("a.b".to_string(), "strong".to_string())]),
            )
            .with_policy_names(names),
        );
        match r.resolve("a.b", "Preferences", "d", &none) {
            Setting::Set {
                value,
                source,
                policy,
                overridden_value,
                ..
            } => {
                assert_eq!(value, "strong");
                assert_eq!(source, "policy");
                assert_eq!(policy.as_deref(), Some("PolicyAB"));
                assert_eq!(overridden_value.as_deref(), Some("weak"));
            }
            o => panic!("{o:?}"),
        }
    }

    #[test]
    fn policy_applies_even_when_profile_unreadable_but_fallback_does_not() {
        let mut r = Resolver::default();
        r.add_status(&SourceStatus::Invalid {
            file: "prefs.js".into(),
            error: "x".into(),
        });
        r.layers.push(Layer::flat(
            LayerKind::Override,
            "policy",
            HashMap::from([("k".to_string(), "1".to_string())]),
        ));
        r.layers.push(Layer::flat(
            LayerKind::Fallback,
            "policy_recommended",
            HashMap::from([("j".to_string(), "1".to_string())]),
        ));
        assert_eq!(r.resolve("k", "prefs.js", "", &none).value(), Some("1"));
        assert!(r.resolve("j", "prefs.js", "", &none).is_unavailable());
        assert!(r.resolve("z", "prefs.js", "", &none).is_unavailable());
    }

    #[test]
    fn fallback_only_when_profile_silent() {
        let mut r = Resolver::default();
        r.add_status(&SourceStatus::Parsed {
            file: "prefs.js".into(),
        });
        r.layers.push(Layer::flat(
            LayerKind::Fallback,
            "policy_recommended",
            HashMap::from([("k".into(), "2".into()), ("j".into(), "3".into())]),
        ));
        r.layers.push(Layer::flat(
            LayerKind::Profile,
            "prefs.js",
            HashMap::from([("k".into(), "0".into())]),
        ));
        assert_eq!(r.resolve("k", "prefs.js", "", &none).value(), Some("0"));
        let j = r.resolve("j", "prefs.js", "", &none);
        assert_eq!(j.value(), Some("3"));
        assert!(j.is_policy());
        assert!(matches!(
            r.resolve("x", "prefs.js", "d", &none),
            Setting::NotSet { .. }
        ));
    }
}
