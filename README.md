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
`Last Version`, `prefs.js`, `user.js`, `compatibility.ini`, `extensions.json`),
extension manifests, enterprise policy files, and the size of storage
directories. It never writes to a browser profile.
Site names in permission exceptions are **redacted by default**: you get counts
per permission and state, and only `--show-sites` lists the sites.

## Browsers and profiles searched

| Family | Browsers (home-relative paths) |
|---|---|
| Chromium | Chromium `.config/chromium`, Chrome (+beta/dev) `.config/google-chrome*`, Chrome for Testing `.config/google-chrome-for-testing`, Brave `.config/BraveSoftware/Brave-Browser`, Edge (+beta/dev) `.config/microsoft-edge*`, Vivaldi, Opera, Thorium, Helium `.config/net.imput.helium` |
| Firefox | Firefox `.mozilla/firefox` and `.config/mozilla/firefox`, LibreWolf `.librewolf` / `.config/librewolf/librewolf`, Waterfox, Zen `.zen` / `.config/zen`, Floorp `.floorp`, Tor Browser and Mullvad Browser (common packaged layouts under `.local/share/…/TorBrowser/Data/Browser` and `.mullvad/mullvadbrowser`) |
| Flatpak | `~/.var/app/<app id>/…` for Firefox, LibreWolf, Zen, Floorp, Waterfox, Tor Browser launcher, Chromium, ungoogled-chromium, Chrome, Brave, Edge, Vivaldi, Helium |
| Custom | any `~/.config/*` directory that is a Chromium user-data dir (`Local State` + a profile with `Preferences`); any `~/.config/helium*` dir (e.g. separate `--user-data-dir` setups such as `helium-alt`), listed even before its first start; `extra_profile_roots` in the config; `--user-data-dir DIR` |

Chromium profiles are `Default`, `Profile N` and the directories named in
`Local State` (only the keys of `profile.info_cache` are read). Profile ids
look like `helium/Default` or `firefox/abcd.default`; use them with
`--profile` and `compare`. The Tor/Mullvad Browser paths are the usual
packaged layouts and were not verified on a real installation.

## Commands

```bash
browserprivacy                       # same as audit
browserprivacy audit                 # per-profile audit
browserprivacy browsers              # installations, versions, policy locations
browserprivacy list-profiles
browserprivacy report                # full report; --json gives privsec.report/v1
browserprivacy compare helium/Default helium-work/Default
browserprivacy --profile firefox suggest --format user-js -o ~/hardening-user.js
browserprivacy suggest --format policies-json --family chromium --baseline
browserprivacy --user-data-dir ~/some/udd audit
browserprivacy completions bash
```

Global flags: `--json` `--verbose` `--quiet` `--config` `--dry-run`
`--show-sites` `--profile SEL` `--user-data-dir DIR` `--help` `--version`

### Exit codes

| code | meaning |
|---|---|
| 0 | success (`audit` always returns 0 on success) |
| 1 | error (e.g. `suggest -o` refused to write) |
| 2 | usage error (unknown profile selector, wrong format for family) |
| 3 | `report` finished and at least one finding needs attention |

### JSON output

- `audit --json`: JSON **array** of per-profile audits, `schema_version: 2`
  (the 0.1 shape plus additive fields; opsec-check imports this).
- `report --json`: the suite's [`privsec.report/v1`](https://github.com/r3dg0d/privsec-tools/blob/main/docs/schema/privsec-report-v1.md)
  envelope with per-profile findings. **Changed in 0.2.0** (it used to be a
  browserprivacy-specific object).
- `browsers`, `list-profiles`, `compare`, `suggest`: documented in
  [`docs/json.md`](docs/json.md), which also lists what a desktop widget
  needs.

## What is checked

- **WebRTC**: Chromium `webrtc.ip_handling_policy` and the
  `WebRtcLocalIpsAllowedUrls` policy (count only); Firefox
  `media.peerconnection.enabled`, `ice.default_address_only`, `ice.no_host`,
  `ice.proxy_only_if_behind_proxy`.
- **DNS over HTTPS**: Chromium browser-wide `Local State` mode and provider;
  Firefox `network.trr.mode` / `network.trr.uri`; both including policy. Only
  the provider *host* is shown (templates can contain account ids).
- **Cookies**: Chromium default cookie setting, third-party cookie controls
  (current and legacy keys), cookie exception counts; Firefox
  `cookieBehavior` (version-aware default) and clear-on-shutdown (key moved
  in Firefox 128).
- **Tracking protection**: Chromium Tracking Protection 3PC toggle, Privacy
  Sandbox topics / site-suggested ads / ad measurement, network prediction;
  Firefox ETP category, tracker blocking in all windows, fingerprinters,
  cryptominers, query stripping, Global Privacy Control, resistFingerprinting.
- **Telemetry**: Chromium metrics reporting, Firefox data upload.
- **Proxy** mode (reported, not judged).
- **Enterprise policy**: Chromium `managed/` and `recommended/` JSON in
  `/etc/chromium/policies` (Chromium, ungoogled-chromium, Helium — the Helium
  binary reads this path), `/etc/opt/chrome/policies`, `/etc/brave/policies`,
  `/etc/opt/edge/policies`; NixOS `programs.chromium.extraOpts` writes the
  Chromium location. Firefox `/etc/firefox/policies/policies.json` (Firefox
  only), `distribution/policies.json` of the installation (found through
  `compatibility.ini`, which also covers NixOS store paths) and autoconfig
  (`mozilla.cfg` via `general.config.filename`). Managed policy overrides
  the profile: such settings have `source: "policy"`, the policy name and
  the overridden profile value.
- **Browser version** from `Last Version` / `compatibility.ini` /
  `platform.ini`, used for version-aware defaults and keys; checks whose key
  or default moved carry a `version_note`.
- **Extensions**: inventory plus permission analysis from granted permissions
  in `Preferences`, manifests under `Extensions/`, or Firefox
  `extensions.json`: host access breadth (`<all_urls>` etc.), sensitive API
  permissions, install source (store, policy, unpacked, sideloaded,
  component) and a coarse risk level. Extension storage is never opened.
- **Site permissions** (Chromium): defaults and counts per permission; site
  names only with `--show-sites`. Firefox keeps them in `permissions.sqlite`,
  which is not opened, so they are reported as unavailable.
- **Storage footprint**: files and bytes, not entry counts.

### Reading results

Every setting has one of three states (JSON field `state`): `set` (with
`value`, `source` and `meaning`), `not_set` (the browser's `default`
applies) and `unavailable` (the source could not be read, so the setting is
**unknown** — never treated as passing). Each check also has an
`assessment`: `hardened`, `default`, `weak`, `unknown`, `info` or
`not_applicable`.

Forks (Brave, Helium, Vivaldi, Opera, LibreWolf, Zen, Tor/Mullvad Browser…)
change defaults in code or bundled files that are not read. For them an
absent key is shown with the upstream default but assessed as `info`, not
as weak.

## Hardening suggestions (`suggest`)

`suggest` turns the recommendations of the selected profiles (or, with
`--baseline` / when no profile of the family exists, the full baseline)
into a file **you** review and apply:

- `--format policies-json --family chromium`: a managed-policy JSON for
  `/etc/<browser>/policies/managed/` (or NixOS `programs.chromium.extraOpts`).
  Use `--doh-template URL` to get `DnsOverHttpsMode: secure` with a provider.
- `--format policies-json --family firefox`: a `policies.json`.
- `--format user-js`: a commented Firefox `user.js`.

`--only-weak` limits it to explicitly weak values. `-o FILE` writes the file
atomically with mode 0600, refuses to overwrite without `--force`, refuses
symlinks, and refuses any path inside a browser profile or user-data dir.
Suggestions are opinions (e.g. Strict ETP or disabling preloading can break
sites); read the comment next to each line.

## Config (XDG)

`~/.config/browserprivacy/config.toml` (or `--config`, `BROWSERPRIVACY_CONFIG`):

```toml
include_flatpak = true
scan_config_dir = true        # look for unknown Chromium user-data dirs in ~/.config
extra_profile_roots = "~/some/custom/profile-root"   # repeatable
system_root = "/"             # prefix for /etc policy paths (testing)
```

`BROWSERPRIVACY_SYSROOT` overrides `system_root`. browserprivacy keeps no
state and writes nothing except an explicit `suggest -o` file.

## Limitations

- Only files on disk are read; changes not yet flushed by a running browser
  are not seen. Values set through the command line (`--flags`) are not seen.
- Fork defaults are not known (see above). Brave Shields settings are not
  inspected.
- Policy locations for Vivaldi, Opera, Thorium, Chrome for Testing and
  Flatpak builds are not known, so policies are reported as not checked
  for them. LibreWolf/Zen/Floorp system-wide policy directories are not
  read (only the installation's `distribution/policies.json`). When several
  Firefox policy files exist, `/etc` entries are given precedence, which
  may differ from Firefox's own choice.
- Chromium Tracking Protection and Privacy Sandbox key names change between
  versions; results for them are medium confidence.
- Extension risk is a heuristic over permissions, not a malware verdict.
- Generic `~/.config` scanning can list Chromium-based apps that keep a
  browser-style user-data dir; disable with `scan_config_dir = false`.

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
