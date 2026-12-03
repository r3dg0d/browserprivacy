# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
