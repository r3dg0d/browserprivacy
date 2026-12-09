# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- Update serde_json to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650,
  RUSTSEC-2026-0659) and serde to 1.0.230. Lockfile-only change.

## [0.2.0] - 2026-12-04

### Changed (breaking)
- `report --json` now emits the suite's `privsec.report/v1` envelope with
  per-profile findings (stable ids `browser.<check>:<profile id>`) and a
  `profiles` summary. The old browserprivacy-specific report object is gone.
  `report` exits 3 when a finding needs attention.
- `list-profiles --json` carries `schema_version: 2` and new profile fields.
- The XDG config/cache/state/data directories are no longer created on every
  run (the tool keeps no state).
- Brave is looked for at `~/.config/BraveSoftware/Brave-Browser` (the real
  location) as well as the old `~/.config/brave-browser`.

### Unchanged for consumers
- `audit --json` is still a JSON array of per-profile audits with
  `schema_version: 2`. All additions are new fields, so opsec-check (which
  accepts schema_version 2) needs no update.

### Added
- Discovery of Chrome beta/dev, Chrome for Testing, Edge beta/dev, Vivaldi
  snapshot, LibreWolf (XDG), Zen, Floorp, Tor Browser and Mullvad Browser
  layouts, more Flatpak apps, unknown Chromium user-data dirs under
  `~/.config` (e.g. separate Helium dirs such as `helium-work`), empty
  `~/.config/helium*` dirs, Chromium profiles named in `Local State`, and
  `--user-data-dir`. Profiles get stable ids (`helium/Default`).
- `browsers` command; global `--profile` selector.
- Browser version detection (`Last Version`, `compatibility.ini`,
  `platform.ini`) and version-aware checks (Firefox cookie default changed in
  103, clear-on-shutdown key moved in 128, Chromium legacy third-party-cookie
  key, Privacy Sandbox keys) with `version_note`.
- Enterprise policy inspection: Chromium managed/recommended policies (incl.
  Helium and NixOS-generated files), Firefox `policies.json` and autoconfig.
  Policies override profile values (`source: "policy"`, `policy`,
  `overridden_value`).
- `checks[]` per profile with `assessment`: WebRTC, DoH (provider host only),
  cookie policy, tracking protection (ETP, Privacy Sandbox, Tracking
  Protection, preloading, query stripping, GPC, RFP), telemetry, proxy.
- Extension permission analysis: host access breadth, sensitive permissions,
  install source, risk level; host patterns only with `--show-sites`.
- `compare A B` of setting states and extensions.
- `suggest --format policies-json|user-js` producing a file to review and
  apply yourself (atomic 0600 write, refuses profile directories).
- `docs/json.md` documenting all JSON shapes for widget authors.
- Exit codes: 2 for usage errors, 3 for `report` attention.


### Fixed
- Invalid Chromium `Preferences` JSON was silently treated as an empty
  object, so every setting looked "not configured". Settings are now
  `unavailable` with the parse error, and suggestions don't assume weak
  defaults for unknown values.
- LevelDB file counts were presented as local-storage entry counts and
  service-worker database files as registration counts. Storage is now
  reported as files and bytes, labelled as sizes.
- Missing settings were indistinguishable from disabled ones. Each setting is
  now `set`, `not_set` (with the browser default) or `unavailable`.
- Permission exceptions printed every site and, when no `setting` key was
  present, the whole per-site metadata object. Output is now counts per
  permission/state; site names only with `--show-sites`.
- Chromium secure-DNS was read from per-profile `Preferences`; it lives in
  the browser-wide `Local State`.
- WebRTC fell back to the unrelated camera/mic content setting.
- Firefox: a missing `prefs.js` looked like all-default settings; service
  workers were "counted" by matching `sw` in file names.

### Added
- `--show-sites`.
- `sources` (per-file parse status) and plain-language `meaning` for values.
- JSON `schema_version: 2`.

## [0.1.0] - 2026-09-21

### Added
- Initial release of `browserprivacy`
- Read-only privacy auditor for Chromium- and Firefox-family browser profiles on Linux
- Global flags: `--json`, `--verbose`, `--quiet`, `--config`, `--dry-run`
- Shell completions via `completions` subcommand
- XDG Base Directory support for config/cache/state
- Nix flake for reproducible builds
- GitHub Actions CI
