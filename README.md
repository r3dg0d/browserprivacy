# browserprivacy

**Read-only** privacy auditor for **Chromium-family** and **Firefox-family** browser profiles on Linux.

Owner: **r3dg0d** · License: **MIT**

## Hard privacy guarantees

This tool **NEVER** extracts:

- passwords / Login Data  
- auth tokens  
- session cookies / cookie **values**  
- `key4.db` / NSS credential material  

It only reads specific keys from settings files (`Preferences`, `Local State`,
`prefs.js`, `user.js`, `extensions.json`), and the size of storage directories.
Site names in permission exceptions are **redacted by default**: you get counts
per permission and state, and only `--show-sites` lists the sites.

## Profiles searched

| Path | Browser |
|------|---------|
| `~/.mozilla/firefox` | Firefox |
| `~/.config/chromium` | Chromium |
| `~/.config/google-chrome` | Chrome |
| `~/.config/brave-browser` | Brave |
| `~/.config/microsoft-edge`, `vivaldi`, `opera` | Other Chromium |
| `~/.var/app/...` | Flatpak variants (optional) |

## Commands

```bash
browserprivacy              # same as audit
browserprivacy audit
browserprivacy list-profiles
browserprivacy report
browserprivacy --json audit
browserprivacy --dry-run audit
browserprivacy completions bash
```

Global flags: `--json` `--verbose` `--quiet` `--config` `--dry-run` `--show-sites` `--help` `--version`

## What is checked

 - WebRTC IP handling (Chromium) / peerconnection prefs (Firefox)
- Secure DNS: Chromium's browser-wide `Local State`, Firefox `network.trr.mode`
- Proxy mode
- Cookie policy and third-party cookies
- Storage footprint: files and bytes of Local Storage, IndexedDB and service
  worker storage. These are **sizes, not entry or registration counts**:
  LevelDB/SQLite files do not map to sites.
- Site permission defaults and per-permission exception counts (Chromium).
  Firefox keeps permissions in `permissions.sqlite`, which is not opened, so
  they are reported as unavailable.
- Extension inventory

### Reading results

Every setting has one of three states (JSON field `state`):

| state | meaning |
|---|---|
| `set` | found on disk, with `value`, `source` file and a plain-language `meaning` |
| `not_set` | the key is absent, so the browser's built-in `default` applies |
| `unavailable` | the source file was missing, unreadable or invalid, so the setting is **unknown** |

`sources` lists each file and whether it was parsed. An invalid `Preferences`
file is reported as such: it is not treated as an empty configuration, and
no suggestion assumes a weak setting that could not be read. JSON output
carries `schema_version: 2`.

Plus **informational** remediation suggestions.

## Config (XDG)

`~/.config/browserprivacy/config.toml`:

```toml
include_flatpak = true
# extra_profile_roots = ~/some/custom/profile-root
```

## Install

```bash
cargo install --path .
```

## Development

```bash
cargo test
cargo build --release
cargo run -- --help
```

## Disclaimer

Suggestions are educational. Browser privacy is a moving target — verify critical settings in the browser UI (`about:config`, `chrome://settings`) yourself.
