use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Version of the `ProfileAudit` JSON shape.
pub const SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum BrowserFamily {
    #[default]
    Firefox,
    Chromium,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProfileRef {
    pub browser: String,
    pub family: BrowserFamily,
    pub name: String,
    pub path: PathBuf,
}

/// A browser setting as found on disk. Three states are kept apart:
/// explicitly set, absent (the browser's built-in default applies), and
/// unknown because the source could not be read.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Setting {
    Set {
        key: String,
        value: String,
        source: String,
        /// Human meaning of `value`, when known.
        #[serde(skip_serializing_if = "Option::is_none")]
        meaning: Option<String>,
    },
    NotSet {
        key: String,
        /// What the browser does by default when the key is absent.
        default: String,
    },
    Unavailable {
        reason: String,
    },
}

impl Setting {
    pub fn value(&self) -> Option<&str> {
        match self {
            Setting::Set { value, .. } => Some(value),
            _ => None,
        }
    }

    pub fn summary(&self) -> String {
        match self {
            Setting::Set {
                key,
                value,
                source,
                meaning,
            } => match meaning {
                Some(m) => format!("{key} = {value} ({m}) [{source}]"),
                None => format!("{key} = {value} [{source}]"),
            },
            Setting::NotSet { key, default } => {
                format!("{key} not set — browser default: {default}")
            }
            Setting::Unavailable { reason } => format!("unknown — {reason}"),
        }
    }
}

/// Status of a configuration file the audit depends on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SourceStatus {
    Parsed { file: String },
    Missing { file: String },
    Unreadable { file: String, error: String },
    Invalid { file: String, error: String },
}

impl SourceStatus {
    pub fn is_parsed(&self) -> bool {
        matches!(self, SourceStatus::Parsed { .. })
    }

    pub fn reason(&self) -> String {
        match self {
            SourceStatus::Parsed { file } => format!("{file} parsed"),
            SourceStatus::Missing { file } => format!("{file} not found"),
            SourceStatus::Unreadable { file, error } => format!("{file} unreadable: {error}"),
            SourceStatus::Invalid { file, error } => format!("{file} is not valid: {error}"),
        }
    }
}

/// Size of an on-disk store. This describes the store, not how many sites
/// or registrations it holds: LevelDB/SQLite files do not map 1:1 to entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DirStats {
    pub files: u64,
    pub bytes: u64,
}

impl DirStats {
    /// Walk a directory without following symlinks.
    pub fn of(path: &Path) -> Option<Self> {
        let meta = std::fs::symlink_metadata(path).ok()?;
        if meta.is_file() {
            return Some(Self {
                files: 1,
                bytes: meta.len(),
            });
        }
        if !meta.is_dir() {
            return None;
        }
        let mut s = Self::default();
        for e in walkdir::WalkDir::new(path)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if e.file_type().is_file() {
                s.files += 1;
                s.bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
        Some(s)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StorageFootprint {
    pub local_storage: Option<DirStats>,
    pub indexed_db: Option<DirStats>,
    pub service_worker: Option<DirStats>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExtensionInfo {
    pub id: String,
    pub name: Option<String>,
    pub version: Option<String>,
    pub enabled: Option<bool>,
}

/// One site exception. Only included with `--show-sites`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PermissionInfo {
    pub site: String,
    pub permission: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionDefault {
    pub permission: String,
    pub setting: Setting,
}

/// Per-permission counts of site exceptions (no site names).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct PermissionCounts {
    pub permission: String,
    pub allowed: u64,
    pub blocked: u64,
    pub ask: u64,
    pub other: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Permissions {
    pub defaults: Vec<PermissionDefault>,
    pub exceptions: Vec<PermissionCounts>,
    /// Site-level detail; `None` unless explicitly requested.
    pub sites: Option<Vec<PermissionInfo>>,
    /// Set when permissions could not be read at all.
    pub unavailable: Option<String>,
}

impl Default for Permissions {
    fn default() -> Self {
        Self {
            defaults: vec![],
            exceptions: vec![],
            sites: None,
            unavailable: Some("not inspected".into()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileAudit {
    pub schema_version: u32,
    pub profile: ProfileRef,
    pub sources: Vec<SourceStatus>,
    pub webrtc: Setting,
    pub doh: Setting,
    pub proxy: Setting,
    pub cookie_policy: Setting,
    pub third_party_cookies: Setting,
    pub storage: StorageFootprint,
    pub permissions: Permissions,
    pub extensions: Vec<ExtensionInfo>,
    pub notes: Vec<String>,
    pub suggestions: Vec<String>,
}

impl ProfileAudit {
    pub fn new(profile: &ProfileRef) -> Self {
        let u = || Setting::Unavailable {
            reason: "not inspected".into(),
        };
        Self {
            schema_version: SCHEMA_VERSION,
            profile: profile.clone(),
            sources: vec![],
            webrtc: u(),
            doh: u(),
            proxy: u(),
            cookie_policy: u(),
            third_party_cookies: u(),
            storage: StorageFootprint::default(),
            permissions: Permissions::default(),
            extensions: vec![],
            notes: vec![],
            suggestions: vec![],
        }
    }
}

/// Options that change what is disclosed in the output.
#[derive(Debug, Clone, Copy, Default)]
pub struct AuditOptions {
    /// Include per-site permission exceptions (site names). Off by default.
    pub show_sites: bool,
}
