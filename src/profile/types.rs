use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Version of the `ProfileAudit` JSON shape.
///
/// Version 2 is still current: everything added in 0.2.0 is additive
/// (new fields only), so consumers written for version 2 keep working.
pub const SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum BrowserFamily {
    #[default]
    Firefox,
    Chromium,
}

impl BrowserFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            BrowserFamily::Firefox => "firefox",
            BrowserFamily::Chromium => "chromium",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProfileRef {
    pub browser: String,
    pub family: BrowserFamily,
    pub name: String,
    pub path: PathBuf,
    /// Stable selector: `<browser_id>/<profile directory name>`.
    #[serde(default)]
    pub id: String,
    /// Identifier of the browser installation (user-data / profile root).
    #[serde(default)]
    pub browser_id: String,
    /// The Chromium user-data dir or Firefox profile root this profile lives in.
    #[serde(default)]
    pub root: PathBuf,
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
        /// File the value came from, or `policy` / `policy_recommended` /
        /// `autoconfig` when an administrator setting decides it.
        source: String,
        /// Human meaning of `value`, when known.
        #[serde(skip_serializing_if = "Option::is_none")]
        meaning: Option<String>,
        /// Enterprise policy (or policy file) that sets the value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        policy: Option<String>,
        /// Profile value that the policy overrides, if the profile also sets it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        overridden_value: Option<String>,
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
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set(key: &str, value: &str, source: &str, meaning: Option<String>) -> Self {
        Setting::Set {
            key: key.into(),
            value: value.into(),
            source: source.into(),
            meaning,
            policy: None,
            overridden_value: None,
        }
    }

    pub fn value(&self) -> Option<&str> {
        match self {
            Setting::Set { value, .. } => Some(value),
            _ => None,
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn is_unavailable(&self) -> bool {
        matches!(self, Setting::Unavailable { .. })
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn is_policy(&self) -> bool {
        matches!(self, Setting::Set { source, .. } if source.starts_with("policy") || source == "autoconfig")
    }

    /// Short machine-friendly state name.
    pub fn state(&self) -> &'static str {
        match self {
            Setting::Set { .. } => "set",
            Setting::NotSet { .. } => "not_set",
            Setting::Unavailable { .. } => "unavailable",
        }
    }

    pub fn summary(&self) -> String {
        match self {
            Setting::Set {
                key,
                value,
                source,
                meaning,
                policy,
                overridden_value,
            } => {
                let mut s = match meaning {
                    Some(m) => format!("{key} = {value} ({m})"),
                    None => format!("{key} = {value}"),
                };
                match policy {
                    Some(p) => s.push_str(&format!(" [{source}: {p}]")),
                    None => s.push_str(&format!(" [{source}]")),
                }
                if let Some(o) = overridden_value {
                    s.push_str(&format!(" (overrides profile value {o})"));
                }
                s
            }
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

    pub fn is_invalid(&self) -> bool {
        matches!(
            self,
            SourceStatus::Invalid { .. } | SourceStatus::Unreadable { .. }
        )
    }

    pub fn file(&self) -> &str {
        match self {
            SourceStatus::Parsed { file }
            | SourceStatus::Missing { file }
            | SourceStatus::Unreadable { file, .. }
            | SourceStatus::Invalid { file, .. } => file,
        }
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

/// How much of the web an extension can read or change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HostAccess {
    /// `<all_urls>`, `*://*/*` or equivalent.
    AllSites,
    /// Wildcard host patterns covering many sites (e.g. `*://*.example.com/*` × many).
    ManySites,
    /// A small number of specific hosts.
    SpecificSites,
    /// No host permissions.
    None,
    /// Permissions could not be read.
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionRisk {
    Low,
    Medium,
    High,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExtensionInfo {
    pub id: String,
    pub name: Option<String>,
    pub version: Option<String>,
    pub enabled: Option<bool>,
    /// `extension`, `theme`, `component` (built into the browser) or `other`.
    #[serde(default)]
    pub kind: String,
    /// Where it came from: `store`, `policy`, `unpacked`, `sideloaded`,
    /// `component`, `system`, `user` or `unknown`.
    #[serde(default)]
    pub install_source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_version: Option<u64>,
    /// API permissions (not host patterns).
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Subset of `permissions` that grant access to browsing data or traffic.
    #[serde(default)]
    pub sensitive_permissions: Vec<String>,
    #[serde(default)]
    pub host_access: HostAccess,
    /// Number of distinct host patterns (including content-script matches).
    #[serde(default)]
    pub host_permission_count: usize,
    /// Host patterns that match every site; never site-specific.
    #[serde(default)]
    pub broad_host_patterns: Vec<String>,
    /// All host patterns. Only with `--show-sites` (they can name sites).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_patterns: Option<Vec<String>>,
    /// `granted` (what the browser recorded as granted), `manifest`
    /// (what the extension requests) or `unavailable`.
    #[serde(default)]
    pub permissions_source: String,
    #[serde(default)]
    pub risk: ExtensionRisk,
    #[serde(default)]
    pub risk_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ExtensionSummary {
    /// Extensions and themes a user or administrator installed (no components).
    pub installed: usize,
    pub enabled: usize,
    pub all_sites: usize,
    pub high_risk: usize,
    pub medium_risk: usize,
    pub policy_installed: usize,
    pub unpacked_or_sideloaded: usize,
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

/// Browser version as recorded in the profile or user-data dir.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct VersionInfo {
    /// Version string as written by the browser (`Last Version`, `compatibility.ini`).
    pub version: Option<String>,
    /// Major version of the browser engine (Chromium / Gecko), used for
    /// version-aware checks.
    pub engine_major: Option<u32>,
    /// File(s) the version was read from.
    pub source: Option<String>,
    /// Why no version is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<String>,
}

/// A policy file that was looked for.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PolicySource {
    /// `managed`, `recommended`, `policies_json` or `autoconfig`.
    pub scope: String,
    pub path: String,
    #[serde(flatten)]
    pub status: SourceStatus,
    /// Number of policies (or prefs) defined by this file.
    pub entries: usize,
}

/// One policy that is in force. Values are not listed here (they can hold
/// URLs or hostnames); the value of every policy that maps to a checked
/// setting appears in that setting.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PolicyEntry {
    pub name: String,
    pub scope: String,
    /// Setting key this policy decides, when the tool maps it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub affects: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct PolicyReport {
    /// Directories or files that were checked (whether or not they exist).
    pub checked: Vec<String>,
    pub sources: Vec<PolicySource>,
    pub policies: Vec<PolicyEntry>,
    /// Set when the policy location for this browser is not known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Area {
    Webrtc,
    Dns,
    Cookies,
    Tracking,
    Proxy,
    Telemetry,
}

/// Plain assessment of a check's effective value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Assessment {
    /// A protective value is in effect (set explicitly, by policy, or by default).
    Hardened,
    /// Browser default applies; a stronger option exists.
    Default,
    /// Explicitly weaker than the default, or exposes data.
    Weak,
    /// The value could not be read.
    Unknown,
    /// Reported for information; not judged.
    Info,
    /// Does not apply to this browser/version.
    NotApplicable,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NamedValue {
    pub name: String,
    pub value: serde_json::Value,
}

/// A configuration change the user could apply themselves.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Recommendation {
    pub reason: String,
    /// Chromium enterprise policy implementing the change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chromium_policy: Option<NamedValue>,
    /// Firefox preference implementing the change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firefox_pref: Option<NamedValue>,
}

/// One privacy-relevant setting, evaluated.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Check {
    /// Stable identifier, e.g. `webrtc.ip_handling`.
    pub id: String,
    pub area: Area,
    pub title: String,
    pub setting: Setting,
    pub assessment: Assessment,
    /// Set when the key or its default changed between browser versions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommendation: Option<Recommendation>,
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
    // ---- added in 0.2.0 (additive; schema_version stays 2) ----
    #[serde(default)]
    pub browser_version: VersionInfo,
    #[serde(default)]
    pub policies: PolicyReport,
    #[serde(default)]
    pub checks: Vec<Check>,
    #[serde(default)]
    pub extension_summary: ExtensionSummary,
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
            browser_version: VersionInfo::default(),
            policies: PolicyReport::default(),
            checks: vec![],
            extension_summary: ExtensionSummary::default(),
        }
    }

    pub fn check(&self, id: &str) -> Option<&Check> {
        self.checks.iter().find(|c| c.id == id)
    }
}

/// Options that change what is read or disclosed.
#[derive(Debug, Clone)]
pub struct AuditOptions {
    /// Include per-site permission exceptions and extension host patterns
    /// (site names). Off by default.
    pub show_sites: bool,
    /// Prefix for system-wide policy paths (`/etc/...`); `/` normally.
    pub sysroot: PathBuf,
}

impl Default for AuditOptions {
    fn default() -> Self {
        Self {
            show_sites: false,
            sysroot: PathBuf::from("/"),
        }
    }
}
