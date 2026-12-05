# browserprivacy JSON interface

Every command below is non-interactive, read-only and prints one complete
JSON document on stdout with `--json` (logs go to stderr). On failure the
document is `{"schema_version":1,"error":{"code":"usage"|"error","message":…}}`
with exit code 2 (usage) or 1 (other errors). Fields may be added in later
versions; consumers must ignore unknown fields.

Global flags that matter for a UI:

| flag | effect |
|---|---|
| `--profile SEL` (repeatable) | restrict to profiles; `SEL` is a profile id (`helium/Default`), a browser id (`helium` = all its profiles) or a profile path |
| `--user-data-dir DIR` (repeatable) | also audit a custom Chromium user-data dir or Firefox profile root |
| `--show-sites` | include site names (permission exceptions, extension host patterns). Off by default |
| `--dry-run` | `report`/`audit`: list what would be audited; `suggest`: do not write `--output` |

Exit codes: `0` success; `1` error; `2` usage error; `3` only from `report`,
when at least one finding is `attention_recommended` or `configuration_issue`.
`audit` always exits 0 on success (opsec-check depends on this).

## Widget building blocks

| widget need | command |
|---|---|
| browser selection | `browserprivacy --json browsers` |
| profile selection | `browserprivacy --json list-profiles` |
| findings | `browserprivacy --json report` |
| full per-profile state (settings, tracking protection, cookies, WebRTC, DoH, policies, permissions, extensions) | `browserprivacy --json [--profile SEL] audit` |
| extension inventory | `audit` → `[].extensions`, `[].extension_summary` |
| permission summaries | `audit` → `[].permissions` |
| tracking protection | `audit` → `[].checks[]` with `area == "tracking"` |
| profile comparison | `browserprivacy --json compare A B` |
| recommended changes + export | `browserprivacy --json [--profile SEL] suggest --format policies-json\|user-js [--family …] [-o FILE]` |

## `browsers` (schema_version 1)

```json
{
  "schema_version": 1,
  "count": 2,
  "browsers": [
    {
      "id": "helium-alt",
      "label": "Helium (helium-alt)",
      "family": "chromium",
      "root": "/home/user/.config/helium-alt",
      "origin": "scan",
      "version": {"version": null, "engine_major": null, "source": null,
                  "unavailable": "neither 'Last Version' nor a version in Preferences was found"},
      "policy_locations": ["/etc/chromium/policies"],
      "profile_count": 0,
      "profiles": [],
      "note": "no profile found: the browser has not been started with this directory yet, or profiles live elsewhere"
    }
  ]
}
```

- `origin`: `known` (built-in path list), `scan` (found under `~/.config`),
  `config` (`extra_profile_roots`) or `cli` (`--user-data-dir`).
- `policy_locations`: `null` when the policy location of that browser is not
  known (Vivaldi, Opera, Thorium, Chrome for Testing, Flatpak builds,
  unknown forks).
- `profiles[]`: `{id, name, path}`.

## `list-profiles` (schema_version 2)

`{"schema_version": 2, "count": N, "profiles": [ProfileRef]}` where

```json
{"browser": "Helium", "family": "chromium", "name": "Default",
 "path": "/home/user/.config/net.imput.helium/Default",
 "id": "helium/Default", "browser_id": "helium",
 "root": "/home/user/.config/net.imput.helium"}
```

## `audit`: array of ProfileAudit (schema_version 2)

The array shape and every field of 0.1.x are unchanged; 0.2.0 only adds
fields. Key fields:

| field | meaning |
|---|---|
| `schema_version` | `2` |
| `profile` | ProfileRef (above) |
| `sources[]` | `{status: parsed\|missing\|unreadable\|invalid, file, error?}` per settings file |
| `webrtc`, `doh`, `proxy`, `cookie_policy`, `third_party_cookies` | Setting (below), kept for 0.1 consumers |
| `browser_version` | `{version, engine_major, source, unavailable?}` |
| `policies` | `{checked: [path], sources: [{scope, path, status, file, error?, entries}], policies: [{name, scope, affects?}], unavailable?}`. Policy *values* are not listed (they can contain URLs); a mapped policy's value appears in the setting it decides |
| `checks[]` | evaluated settings, see below |
| `permissions` | `{defaults: [{permission, setting}], exceptions: [{permission, allowed, blocked, ask, other}], sites: null \| [{site, permission, state}], unavailable}`; `sites` only with `--show-sites`; Firefox: `unavailable` |
| `extensions[]` | see below |
| `extension_summary` | `{installed, enabled, all_sites, high_risk, medium_risk, policy_installed, unpacked_or_sideloaded}` (components excluded) |
| `storage` | `{local_storage, indexed_db, service_worker}`: `{files, bytes}` or null — sizes, not entry counts |
| `suggestions[]`, `notes[]` | plain text |

### Setting

Tagged by `state`:

```json
{"state": "set", "key": "dns_over_https.mode", "value": "secure",
 "source": "policy", "meaning": "always use the configured DoH provider",
 "policy": "DnsOverHttpsMode", "overridden_value": "off"}
{"state": "not_set", "key": "webrtc.ip_handling_policy", "default": "default (…)"}
{"state": "unavailable", "reason": "Preferences is not valid: …"}
```

`source` is the file (`Preferences`, `Local State`, `prefs.js`, `user.js`)
or `policy` (managed policy, Firefox `policies.json`, autoconfig
`lockPref`/`pref`) or `policy_recommended` (Chromium recommended policy,
Firefox `Preferences` policy with status `default`, autoconfig
`defaultPref`). `policy` names the policy (or `lockPref in mozilla.cfg`);
`overridden_value` is the profile's own value that the policy overrides.

### Check

```json
{"id": "cookies.behavior", "area": "cookies", "title": "Cookie policy",
 "setting": {Setting}, "assessment": "hardened",
 "version_note": "The default changed from 4 to 5 (Total Cookie Protection) in Firefox 103.",
 "recommendation": {"reason": "…", "firefox_pref": {"name": "network.cookie.cookieBehavior", "value": 5}}}
```

- `area`: `webrtc`, `dns`, `cookies`, `tracking`, `proxy`, `telemetry`.
- `assessment`: `hardened` (protective value in effect), `default` (browser
  default; a stronger option exists), `weak` (explicitly weaker / exposes
  data), `unknown` (could not be read — never a pass), `info` (not judged,
  e.g. forks whose defaults are not readable), `not_applicable`.
- `version_note`: set when the key or default moved between versions.
- `recommendation`: `chromium_policy` or `firefox_pref` `{name, value}`.

Check ids — Chromium: `webrtc.ip_handling`, `webrtc.local_ips_allowed_urls`,
`dns.doh_mode`, `dns.doh_provider` (host only), `proxy.mode`,
`cookies.default`, `cookies.third_party`, `tracking.block_all_3pc`,
`tracking.privacy_sandbox_topics`, `tracking.privacy_sandbox_site_ads`,
`tracking.privacy_sandbox_measurement`, `tracking.network_prediction`,
`telemetry.metrics_reporting`. Firefox: `webrtc.enabled`,
`webrtc.default_address_only`, `webrtc.no_host`,
`webrtc.proxy_only_if_behind_proxy`, `dns.doh_mode`, `dns.doh_provider`,
`proxy.mode`, `cookies.behavior`, `cookies.clear_on_shutdown`,
`tracking.etp_category`, `tracking.trackers_all_windows`,
`tracking.fingerprinters`, `tracking.cryptominers`,
`tracking.query_stripping`, `tracking.global_privacy_control`,
`tracking.resist_fingerprinting`, `telemetry.upload`.

### Extension

```json
{"id": "…", "name": "…", "version": "1.2", "enabled": true,
 "kind": "extension", "install_source": "store", "manifest_version": 3,
 "permissions": ["storage", "tabs"], "sensitive_permissions": ["tabs"],
 "host_access": "all_sites", "host_permission_count": 3,
 "broad_host_patterns": ["<all_urls>"], "host_patterns": null,
 "permissions_source": "granted", "risk": "high",
 "risk_reasons": ["can read and change data on all sites", "sensitive permissions: tabs"]}
```

`kind`: `extension|theme|component|other`; `install_source`:
`store|user|policy|unpacked|sideloaded|component|system|unknown`;
`host_access`: `all_sites|many_sites|specific_sites|none|unknown`;
`risk`: `low|medium|high|unknown` (breadth of access, not malice);
`host_patterns` only with `--show-sites`.

## `report`: privsec.report/v1

Envelope per `privsec-tools/docs/schema/privsec-report-v1.md`, plus two
additive extensions: each finding carries `profile` (profile id), `area`
and, for setting findings, `assessment`; the top level carries
`profiles[]`:

```json
{"profile": ProfileRef, "browser_version": {…}, "hardened": 5, "default": 6,
 "weak": 1, "unknown": 0, "policies_in_force": 2, "extensions": {extension_summary}}
```

Finding ids are stable: `browser.<check id>:<profile id>`,
`browser.version:<pid>`, `browser.permissions:<pid>`,
`browser.extensions:<pid>`, `browser.extension.<ext id>:<pid>`,
`browser.policies:<pid>`, `browser.policy_file:<pid>:<path>`,
`browser.source.<file>:<pid>`, `browser.no_profiles`.
Severity: `weak` settings, granted site permissions and high-risk extensions
are `attention_recommended`; unusable settings/policy files are
`configuration_issue`; unknown settings are `informational` with status
`unavailable`. `state` is `partial` when a settings file could not be used.

## `compare A B` (schema_version 1)

```json
{"schema_version": 1, "a": ProfileRef, "b": ProfileRef, "same_family": true,
 "differences": 1,
 "settings": [{"id": "webrtc.ip_handling", "title": "…",
   "a": {"state": "set", "key": "…", "value": "default", "source": "Preferences", "assessment": "default"},
   "b": {"state": "not_set", "key": "…", "source": "default: …", "assessment": "default"},
   "differs": true}],
 "extensions": {"only_a": [{"id": "…", "name": "…"}], "only_b": [], "common": 3},
 "policies_in_force": [0, 2], "note": null}
```

Across families only assessments are compared (`note` says so).

## `suggest` (schema_version 1)

```json
{"schema_version": 1, "format": "policies-json", "family": "chromium",
 "baseline": false, "profiles": ["helium/Default"],
 "changes": [{"check_id": "cookies.third_party", "title": "Third-party cookies",
   "assessment": "default", "current": ["helium/Default: … not set — …"],
   "setting": {"name": "BlockThirdPartyCookies", "value": true}, "reason": "…"}],
 "content": "{\n  \"BlockThirdPartyCookies\": true\n}\n",
 "install_hints": ["…"], "written_to": null, "dry_run": false}
```

`content` is the exact file text; `-o FILE` writes it atomically with mode
0600 (refuses existing files without `--force`, symlinks, and any path inside
a browser profile or user-data dir). Nothing is applied to a browser.
