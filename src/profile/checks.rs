//! Catalogue of evaluated settings (WebRTC, DNS, cookies, tracking
//! protection, proxy, telemetry) for both browser families.

use super::resolve::Resolver;
use super::types::{Area, Assessment, Check, NamedValue, Recommendation, Setting};
use serde_json::{json, Value};

pub struct Ctx<'a> {
    pub r: &'a Resolver,
    /// Engine major version, when known.
    pub major: Option<u32>,
    /// True when the browser is known to use upstream defaults. Forks such
    /// as Brave, Helium, LibreWolf or Tor Browser change defaults in code or
    /// in files this tool does not read, so an absent key is not judged.
    pub defaults_known: bool,
}

fn none(_: &str) -> Option<String> {
    None
}

struct Spec<'a> {
    id: &'a str,
    area: Area,
    title: &'a str,
    setting: Setting,
    /// Effective value when the key is not set.
    default_value: Option<&'a str>,
    assess: &'a dyn Fn(&str) -> Assessment,
    note: Option<String>,
    rec: Option<Recommendation>,
}

fn build(ctx: &Ctx, s: Spec) -> Check {
    let mut assessment = match &s.setting {
        Setting::Unavailable { .. } => Assessment::Unknown,
        Setting::Set { value, .. } => (s.assess)(value),
        Setting::NotSet { .. } => match s.default_value {
            Some(d) => (s.assess)(d),
            None => Assessment::Info,
        },
    };
    // An absent key means the default applies: never "weaker than default".
    if matches!(s.setting, Setting::NotSet { .. }) && assessment == Assessment::Weak {
        assessment = Assessment::Default;
    }
    let mut note = s.note;
    if matches!(s.setting, Setting::NotSet { .. })
        && !ctx.defaults_known
        && matches!(assessment, Assessment::Default | Assessment::Weak)
    {
        assessment = Assessment::Info;
        note.get_or_insert_with(|| {
            "This browser ships its own defaults, which are not read; the upstream default is shown."
                .into()
        });
    }
    // Recommend a change when the effective value is weak or only the
    // default, or when the default of this browser is not known.
    let rec = s.rec.filter(|_| match assessment {
        Assessment::Weak | Assessment::Default => true,
        Assessment::Info => matches!(s.setting, Setting::NotSet { .. }) && !ctx.defaults_known,
        _ => false,
    });
    Check {
        id: s.id.into(),
        area: s.area,
        title: s.title.into(),
        setting: s.setting,
        assessment,
        version_note: note,
        recommendation: rec,
    }
}

fn chromium_rec(reason: &str, policy: &str, value: Value) -> Option<Recommendation> {
    Some(Recommendation {
        reason: reason.into(),
        chromium_policy: Some(NamedValue {
            name: policy.into(),
            value,
        }),
        firefox_pref: None,
    })
}

fn firefox_rec(reason: &str, pref: &str, value: Value) -> Option<Recommendation> {
    Some(Recommendation {
        reason: reason.into(),
        chromium_policy: None,
        firefox_pref: Some(NamedValue {
            name: pref.into(),
            value,
        }),
    })
}

/// Replace a DoH template/URI value with its host names only (templates
/// can carry per-account identifiers in the path).
pub fn redact_doh(s: Setting) -> Setting {
    match s {
        Setting::Set {
            key,
            value,
            source,
            policy,
            ..
        } => {
            let hosts: Vec<String> = value
                .split(|c: char| c.is_whitespace() || c == ',')
                .filter_map(|t| {
                    let rest = t.split_once("://")?.1;
                    Some(rest.split(['/', '{', '?']).next()?.to_string())
                })
                .filter(|h| !h.is_empty())
                .collect();
            let value = if hosts.is_empty() {
                "(set; unparsable)".to_string()
            } else {
                hosts.join(", ")
            };
            Setting::Set {
                key,
                value,
                source,
                meaning: Some("DoH provider host(s); path redacted".into()),
                policy,
                overridden_value: None,
            }
        }
        other => other,
    }
}

pub fn content_setting_meaning(v: &str) -> Option<String> {
    Some(
        match v.parse::<i64>().ok()? {
            0 => "default",
            1 => "allow",
            2 => "block",
            3 => "ask",
            4 => "session only",
            5 => "detect important content",
            _ => return None,
        }
        .into(),
    )
}

pub fn chromium_checks(ctx: &Ctx) -> Vec<Check> {
    let r = ctx.r;
    let p = "Preferences";
    let ls = "Local State";
    let mut out = Vec::new();

    let webrtc_meaning = |v: &str| -> Option<String> {
        Some(
            match v {
                "default" => "all interfaces; local IPs obfuscated with mDNS",
                "default_public_and_private_interfaces" => {
                    "default route, public and private addresses"
                }
                "default_public_interface_only" => "default route, public address only",
                "disable_non_proxied_udp" => "UDP only through a proxy (strictest)",
                _ => return None,
            }
            .into(),
        )
    };
    out.push(build(
        ctx,
        Spec {
            id: "webrtc.ip_handling",
            area: Area::Webrtc,
            title: "WebRTC IP handling",
            setting: r.resolve(
                "webrtc.ip_handling_policy",
                p,
                "default (local IPs hidden behind mDNS; public IP exposed via STUN)",
                &webrtc_meaning,
            ),
            default_value: Some("default"),
            assess: &|v| match v {
                "disable_non_proxied_udp" | "default_public_interface_only" => {
                    Assessment::Hardened
                }
                _ => Assessment::Default,
            },
            note: None,
            rec: chromium_rec(
                "WebRTC can expose your public IP through STUN even with a proxy. Limit it to the default route \
                 (or use 'disable_non_proxied_udp' if all traffic goes through a proxy; a VPN tunnel already covers it).",
                "WebRtcIPHandling",
                json!("default_public_interface_only"),
            ),
        },
    ));
    out.push(build(
        ctx,
        Spec {
            id: "webrtc.local_ips_allowed_urls",
            area: Area::Webrtc,
            title: "Sites allowed to see local IP addresses (policy)",
            setting: r.resolve("webrtc.local_ips_allowed_urls", p, "none", &|v| {
                Some(format!("{v} URL pattern(s); patterns not shown"))
            }),
            default_value: None,
            assess: &|v| {
                if v == "0" {
                    Assessment::Hardened
                } else {
                    Assessment::Weak
                }
            },
            note: None,
            rec: None,
        },
    ));

    let doh_mode = r.resolve(
        "dns_over_https.mode",
        ls,
        "automatic (upgrade to DoH when the system resolver supports it)",
        &|v| {
            Some(
                match v {
                    "off" => "secure DNS off",
                    "automatic" => "use DoH when the current resolver supports it",
                    "secure" => "always use the configured DoH provider",
                    _ => return None,
                }
                .into(),
            )
        },
    );
    let doh_off = doh_mode.value() == Some("off");
    out.push(build(
        ctx,
        Spec {
            id: "dns.doh_mode",
            area: Area::Dns,
            title: "Secure DNS (DNS over HTTPS)",
            setting: doh_mode,
            default_value: Some("automatic"),
            assess: &|v| match v {
                "secure" => Assessment::Hardened,
                "off" => Assessment::Weak,
                _ => Assessment::Default,
            },
            note: None,
            rec: if doh_off {
                chromium_rec(
                    "Secure DNS is off; enable it (Settings → Privacy and security → Security) unless your VPN handles DNS.",
                    "DnsOverHttpsMode",
                    json!("automatic"),
                )
            } else {
                None
            },
        },
    ));
    out.push(build(
        ctx,
        Spec {
            id: "dns.doh_provider",
            area: Area::Dns,
            title: "Secure DNS provider",
            setting: redact_doh(r.resolve(
                "dns_over_https.templates",
                ls,
                "none (automatic mode uses the system resolver's DoH endpoint)",
                &none,
            )),
            default_value: None,
            assess: &|_| Assessment::Info,
            note: None,
            rec: None,
        },
    ));
    out.push(build(
        ctx,
        Spec {
            id: "proxy.mode",
            area: Area::Proxy,
            title: "Proxy mode",
            setting: r.resolve("proxy.mode", p, "system proxy settings", &|v| {
                Some(
                    match v {
                        "direct" => "no proxy",
                        "auto_detect" => "auto-detect (WPAD)",
                        "pac_script" => "PAC script",
                        "fixed_servers" => "fixed proxy servers",
                        "system" => "system settings",
                        _ => return None,
                    }
                    .into(),
                )
            }),
            default_value: None,
            assess: &|_| Assessment::Info,
            note: None,
            rec: None,
        },
    ));
    out.push(build(
        ctx,
        Spec {
            id: "cookies.default",
            area: Area::Cookies,
            title: "Default cookie setting",
            setting: r.resolve(
                "profile.default_content_setting_values.cookies",
                p,
                "allow",
                &content_setting_meaning,
            ),
            default_value: Some("1"),
            assess: &|v| match v {
                "2" | "4" => Assessment::Hardened,
                "1" => Assessment::Default,
                _ => Assessment::Info,
            },
            note: None,
            rec: None,
        },
    ));

    // Third-party cookies: cookie_controls_mode (current) or the legacy key.
    let tp_meaning = |v: &str| -> Option<String> {
        Some(
            match v {
                "0" => "third-party cookies allowed",
                "1" => "third-party cookies blocked",
                "2" => "third-party cookies blocked in incognito only",
                _ => return None,
            }
            .into(),
        )
    };
    let mut tp = r.resolve("profile.cookie_controls_mode", p, "", &tp_meaning);
    let mut tp_note = None;
    if matches!(tp, Setting::NotSet { .. }) {
        let legacy = r.resolve(
            "profile.block_third_party_cookies",
            p,
            "depends on browser and version (Chrome allows third-party cookies by default; some forks block them)",
            &|v| Some(if v == "true" { "blocked" } else { "allowed" }.into()),
        );
        if matches!(legacy, Setting::Set { .. }) {
            tp_note = Some(
                "Read from the legacy key profile.block_third_party_cookies; newer Chromium versions use profile.cookie_controls_mode."
                    .into(),
            );
        }
        tp = legacy;
    }
    out.push(build(
        ctx,
        Spec {
            id: "cookies.third_party",
            area: Area::Cookies,
            title: "Third-party cookies",
            setting: tp,
            default_value: Some("0"),
            assess: &|v| match v {
                "1" | "true" => Assessment::Hardened,
                "0" | "false" => Assessment::Weak,
                _ => Assessment::Default,
            },
            note: tp_note,
            rec: chromium_rec(
                "Third-party cookies may be allowed; block them in Settings → Privacy and security → Third-party cookies.",
                "BlockThirdPartyCookies",
                json!(true),
            ),
        },
    ));
    out.push(build(
        ctx,
        Spec {
            id: "tracking.block_all_3pc",
            area: Area::Tracking,
            title: "Tracking Protection: block all third-party cookies",
            setting: r.resolve(
                "tracking_protection.block_all_3pc_toggle_enabled",
                p,
                "false",
                &none,
            ),
            default_value: None,
            assess: &|v| {
                if v == "true" {
                    Assessment::Hardened
                } else {
                    Assessment::Info
                }
            },
            note: Some(
                "Tracking Protection preferences only exist in newer Chrome releases (about 120 and later); key names may change between versions."
                    .into(),
            ),
            rec: None,
        },
    ));
    let sandbox_note = || {
        let base = "privacy_sandbox.m1.* keys are used by Chrome 115 and later (older versions used privacy_sandbox.apis_enabled_v2). Forks built without Google services usually ship these APIs disabled.";
        Some(match ctx.major {
            Some(m) if m < 115 => {
                format!("{base} This browser reports version {m}, so the key may not apply.")
            }
            _ => base.to_string(),
        })
    };
    for (id, key, title, policy) in [
        (
            "tracking.privacy_sandbox_topics",
            "privacy_sandbox.m1.topics_enabled",
            "Privacy Sandbox: ad topics",
            "PrivacySandboxAdTopicsEnabled",
        ),
        (
            "tracking.privacy_sandbox_site_ads",
            "privacy_sandbox.m1.fledge_enabled",
            "Privacy Sandbox: site-suggested ads",
            "PrivacySandboxSiteEnabledAdsEnabled",
        ),
        (
            "tracking.privacy_sandbox_measurement",
            "privacy_sandbox.m1.ad_measurement_enabled",
            "Privacy Sandbox: ad measurement",
            "PrivacySandboxAdMeasurementEnabled",
        ),
    ] {
        out.push(build(
            ctx,
            Spec {
                id,
                area: Area::Tracking,
                title,
                setting: r.resolve(
                    key,
                    p,
                    "decided by the browser build and its consent prompt",
                    &|v| Some(if v == "true" { "enabled" } else { "disabled" }.into()),
                ),
                default_value: Some("unknown"),
                assess: &|v| match v {
                    "false" => Assessment::Hardened,
                    "true" => Assessment::Weak,
                    _ => Assessment::Default,
                },
                note: sandbox_note(),
                rec: chromium_rec(
                    &format!("Turn off {title} (interest-based advertising APIs)."),
                    policy,
                    json!(false),
                ),
            },
        ));
    }
    out.push(build(
        ctx,
        Spec {
            id: "tracking.network_prediction",
            area: Area::Tracking,
            title: "Page preloading / network prediction",
            setting: r.resolve(
                "net.network_prediction_options",
                p,
                "standard preloading",
                &|v| {
                    Some(
                        match v {
                            "0" => "preload (standard)",
                            "1" => "preload (Wi-Fi only, legacy)",
                            "2" => "never preload",
                            _ => return None,
                        }
                        .into(),
                    )
                },
            ),
            default_value: Some("0"),
            assess: &|v| {
                if v == "2" {
                    Assessment::Hardened
                } else {
                    Assessment::Default
                }
            },
            note: None,
            rec: chromium_rec(
                "Preloading contacts sites (and their trackers) you have not visited; turn it off.",
                "NetworkPredictionOptions",
                json!(2),
            ),
        },
    ));
    out.push(build(
        ctx,
        Spec {
            id: "telemetry.metrics_reporting",
            area: Area::Telemetry,
            title: "Usage statistics and crash reports",
            setting: r.resolve(
                "user_experience_metrics.reporting_enabled",
                ls,
                "off unless enabled at first run",
                &|v| {
                    Some(
                        if v == "true" {
                            "reporting on"
                        } else {
                            "reporting off"
                        }
                        .into(),
                    )
                },
            ),
            default_value: None,
            assess: &|v| match v {
                "false" => Assessment::Hardened,
                "true" => Assessment::Weak,
                _ => Assessment::Info,
            },
            note: None,
            rec: chromium_rec(
                "Usage statistics are sent to the browser vendor; turn them off.",
                "MetricsReportingEnabled",
                json!(false),
            ),
        },
    ));
    out
}

pub fn firefox_checks(ctx: &Ctx) -> Vec<Check> {
    let r = ctx.r;
    let p = "prefs.js";
    let mut out = Vec::new();
    let bool_assess_true = |v: &str| {
        if v == "true" {
            Assessment::Hardened
        } else {
            Assessment::Default
        }
    };

    let pc = r.resolve(
        "media.peerconnection.enabled",
        p,
        "true (WebRTC enabled)",
        &|v| {
            Some(
                if v == "false" {
                    "WebRTC disabled"
                } else {
                    "WebRTC enabled"
                }
                .into(),
            )
        },
    );
    let webrtc_off = pc.value() == Some("false");
    out.push(build(
        ctx,
        Spec {
            id: "webrtc.enabled",
            area: Area::Webrtc,
            title: "WebRTC enabled",
            setting: pc,
            default_value: Some("true"),
            assess: &|v| {
                if v == "false" {
                    Assessment::Hardened
                } else {
                    Assessment::Info
                }
            },
            note: None,
            rec: None,
        },
    ));
    for (id, key, title, default, reason) in [
        (
            "webrtc.default_address_only",
            "media.peerconnection.ice.default_address_only",
            "WebRTC: default route only",
            "false (all interfaces may be used for ICE candidates)",
            "WebRTC may reveal addresses of all interfaces; restrict it to the default route.",
        ),
        (
            "webrtc.no_host",
            "media.peerconnection.ice.no_host",
            "WebRTC: no host candidates",
            "false (local addresses offered as host candidates)",
            "WebRTC offers local addresses as host candidates; disable them.",
        ),
        (
            "webrtc.proxy_only_if_behind_proxy",
            "media.peerconnection.ice.proxy_only_if_behind_proxy",
            "WebRTC: proxy only when a proxy is configured",
            "false",
            "When a proxy is configured, WebRTC can still connect directly; force it through the proxy.",
        ),
    ] {
        let setting = r.resolve(key, p, default, &|v| {
            Some(if v == "true" { "on" } else { "off" }.into())
        });
        let mut c = build(
            ctx,
            Spec {
                id,
                area: Area::Webrtc,
                title,
                setting,
                default_value: Some("false"),
                assess: &bool_assess_true,
                note: None,
                rec: firefox_rec(reason, key, json!(true)),
            },
        );
        if webrtc_off {
            c.assessment = Assessment::NotApplicable;
            c.recommendation = None;
        }
        out.push(c);
    }

    let trr = r.resolve(
        "network.trr.mode",
        p,
        "0 (off unless enabled by region rollout)",
        &|v| {
            Some(
                match v {
                    "0" => "default/off",
                    "2" => "DoH first, fall back to system DNS",
                    "3" => "DoH only",
                    "5" => "explicitly off",
                    _ => return None,
                }
                .into(),
            )
        },
    );
    out.push(build(
        ctx,
        Spec {
            id: "dns.doh_mode",
            area: Area::Dns,
            title: "DNS over HTTPS (TRR mode)",
            setting: trr,
            default_value: Some("0"),
            assess: &|v| match v {
                "2" | "3" => Assessment::Hardened,
                "5" => Assessment::Weak,
                _ => Assessment::Default,
            },
            note: Some("With mode 0 Firefox may still enable DoH through its regional rollout, which is not recorded in prefs.js.".into()),
            rec: firefox_rec(
                "DNS-over-HTTPS is not enforced; set network.trr.mode to 2 (or 3) unless your VPN handles DNS.",
                "network.trr.mode",
                json!(2),
            ),
        },
    ));
    out.push(build(
        ctx,
        Spec {
            id: "dns.doh_provider",
            area: Area::Dns,
            title: "DNS over HTTPS provider",
            setting: redact_doh(r.resolve(
                "network.trr.uri",
                p,
                "Firefox's built-in provider for your region",
                &none,
            )),
            default_value: None,
            assess: &|_| Assessment::Info,
            note: None,
            rec: None,
        },
    ));
    out.push(build(
        ctx,
        Spec {
            id: "proxy.mode",
            area: Area::Proxy,
            title: "Proxy mode",
            setting: r.resolve(
                "network.proxy.type",
                p,
                "5 (use system proxy settings)",
                &|v| {
                    Some(
                        match v {
                            "0" => "no proxy",
                            "1" => "manual proxy",
                            "2" => "PAC URL",
                            "4" => "auto-detect",
                            "5" => "system settings",
                            _ => return None,
                        }
                        .into(),
                    )
                },
            ),
            default_value: None,
            assess: &|_| Assessment::Info,
            note: None,
            rec: None,
        },
    ));

    // Version-aware default: Total Cookie Protection became the default in Firefox 103.
    let (cookie_default, cookie_default_text) = match ctx.major {
        Some(m) if m >= 103 => (Some("5"), "5 (Total Cookie Protection)".to_string()),
        Some(m) => (
            Some("4"),
            format!("4 (block cross-site tracking cookies) on Firefox {m}"),
        ),
        None => (
            None,
            "5 on Firefox 103 and later, 4 on older versions (version unknown)".to_string(),
        ),
    };
    let cookie_meaning = |v: &str| -> Option<String> {
        Some(
            match v {
                "0" => "accept all cookies",
                "1" => "block all third-party cookies",
                "2" => "block all cookies",
                "3" => "block cookies from unvisited sites",
                "4" => "block cross-site tracking cookies",
                "5" => "Total Cookie Protection (partition third-party cookies)",
                _ => return None,
            }
            .into(),
        )
    };
    let cb = r.resolve(
        "network.cookie.cookieBehavior",
        p,
        &cookie_default_text,
        &cookie_meaning,
    );
    let cb_notset = matches!(cb, Setting::NotSet { .. });
    out.push(build(
        ctx,
        Spec {
            id: "cookies.behavior",
            area: Area::Cookies,
            title: "Cookie policy",
            setting: cb,
            default_value: cookie_default,
            assess: &|v| match v {
                "1" | "2" | "5" => Assessment::Hardened,
                "4" => Assessment::Default,
                "0" | "3" => Assessment::Weak,
                _ => Assessment::Info,
            },
            note: cb_notset.then(|| {
                "The default changed from 4 to 5 (Total Cookie Protection) in Firefox 103.".into()
            }),
            rec: firefox_rec(
                "Cookie policy allows cross-site tracking; use Total Cookie Protection (cookieBehavior 5).",
                "network.cookie.cookieBehavior",
                json!(5),
            ),
        },
    ));

    // Clear cookies on shutdown; the per-item key moved in Firefox 128.
    let v2 = ctx.major.is_some_and(|m| m >= 128);
    let item_key = if v2 {
        "privacy.clearOnShutdown_v2.cookiesAndStorage"
    } else {
        "privacy.clearOnShutdown.cookies"
    };
    let sanitize = r.resolve(
        "privacy.sanitize.sanitizeOnShutdown",
        p,
        "false (history and cookies kept on shutdown)",
        &|v| {
            Some(
                if v == "true" {
                    "clear data on shutdown"
                } else {
                    "keep data"
                }
                .into(),
            )
        },
    );
    let item_off = r.raw(item_key).as_deref() == Some("false");
    let mut c = build(
        ctx,
        Spec {
            id: "cookies.clear_on_shutdown",
            area: Area::Cookies,
            title: "Clear cookies on shutdown",
            setting: sanitize,
            default_value: Some("false"),
            assess: &|v| {
                if v == "true" {
                    Assessment::Hardened
                } else {
                    Assessment::Info
                }
            },
            note: Some(format!(
                "Cookie clearing also needs {item_key} (not false){}.",
                if ctx.major.is_none() {
                    "; Firefox 128 and later use privacy.clearOnShutdown_v2.cookiesAndStorage, older versions privacy.clearOnShutdown.cookies (version unknown, older key used)"
                } else {
                    "; the key moved from privacy.clearOnShutdown.cookies in Firefox 128"
                }
            )),
            rec: None,
        },
    );
    if c.assessment == Assessment::Hardened && item_off {
        c.assessment = Assessment::Info;
    }
    out.push(c);

    out.push(build(
        ctx,
        Spec {
            id: "tracking.etp_category",
            area: Area::Tracking,
            title: "Enhanced Tracking Protection level",
            setting: r.resolve(
                "browser.contentblocking.category",
                p,
                "standard",
                &|v| {
                    Some(
                        match v {
                            "standard" => "Standard",
                            "strict" => "Strict",
                            "custom" => "Custom (see individual tracking settings)",
                            _ => return None,
                        }
                        .into(),
                    )
                },
            ),
            default_value: Some("standard"),
            assess: &|v| match v {
                "strict" => Assessment::Hardened,
                "custom" => Assessment::Info,
                _ => Assessment::Default,
            },
            note: None,
            rec: firefox_rec(
                "Enhanced Tracking Protection is on Standard; Strict blocks more trackers (some sites may break).",
                "browser.contentblocking.category",
                json!("strict"),
            ),
        },
    ));
    for (id, key, title, default_on, reason) in [
        (
            "tracking.trackers_all_windows",
            "privacy.trackingprotection.enabled",
            "Block tracking content in all windows",
            false,
            "Tracking content is only blocked in private windows; block it everywhere.",
        ),
        (
            "tracking.fingerprinters",
            "privacy.trackingprotection.fingerprinting.enabled",
            "Block known fingerprinters",
            true,
            "Known fingerprinters are not blocked; re-enable fingerprinter blocking.",
        ),
        (
            "tracking.cryptominers",
            "privacy.trackingprotection.cryptomining.enabled",
            "Block cryptominers",
            true,
            "Cryptominers are not blocked; re-enable cryptominer blocking.",
        ),
        (
            "tracking.query_stripping",
            "privacy.query_stripping.enabled",
            "Strip tracking parameters from URLs",
            false,
            "Known tracking parameters are kept in URLs; enable query stripping.",
        ),
        (
            "tracking.global_privacy_control",
            "privacy.globalprivacycontrol.enabled",
            "Global Privacy Control signal",
            false,
            "Sites are not told you opt out of data sale/sharing; enable Global Privacy Control.",
        ),
    ] {
        let d = if default_on { "true" } else { "false" };
        out.push(build(
            ctx,
            Spec {
                id,
                area: Area::Tracking,
                title,
                setting: r.resolve(key, p, d, &|v| {
                    Some(if v == "true" { "on" } else { "off" }.into())
                }),
                default_value: Some(d),
                assess: &move |v| match (v, default_on) {
                    ("true", _) => Assessment::Hardened,
                    (_, true) => Assessment::Weak,
                    _ => Assessment::Default,
                },
                note: None,
                rec: firefox_rec(reason, key, json!(true)),
            },
        ));
    }
    out.push(build(
        ctx,
        Spec {
            id: "tracking.resist_fingerprinting",
            area: Area::Tracking,
            title: "Resist fingerprinting (RFP)",
            setting: r.resolve("privacy.resistFingerprinting", p, "false", &|v| {
                Some(if v == "true" { "on" } else { "off" }.into())
            }),
            default_value: Some("false"),
            assess: &|v| {
                if v == "true" {
                    Assessment::Hardened
                } else {
                    Assessment::Info
                }
            },
            note: None,
            rec: None,
        },
    ));
    out.push(build(
        ctx,
        Spec {
            id: "telemetry.upload",
            area: Area::Telemetry,
            title: "Technical and interaction data upload",
            setting: r.resolve(
                "datareporting.healthreport.uploadEnabled",
                p,
                "true (telemetry uploaded)",
                &|v| {
                    Some(
                        if v == "true" {
                            "uploading"
                        } else {
                            "not uploading"
                        }
                        .into(),
                    )
                },
            ),
            default_value: Some("true"),
            assess: &|v| {
                if v == "false" {
                    Assessment::Hardened
                } else {
                    Assessment::Default
                }
            },
            note: None,
            rec: firefox_rec(
                "Technical and interaction data is sent to the vendor; turn it off.",
                "datareporting.healthreport.uploadEnabled",
                json!(false),
            ),
        },
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::resolve::{Layer, LayerKind};
    use crate::profile::types::SourceStatus;
    use std::collections::HashMap;

    fn ff(prefs: &[(&str, &str)], major: Option<u32>) -> Vec<Check> {
        let mut r = Resolver::default();
        r.add_status(&SourceStatus::Parsed {
            file: "prefs.js".into(),
        });
        r.layers.push(Layer::flat(
            LayerKind::Profile,
            "prefs.js",
            prefs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<HashMap<_, _>>(),
        ));
        firefox_checks(&Ctx {
            r: &r,
            major,
            defaults_known: true,
        })
    }

    fn get<'a>(c: &'a [Check], id: &str) -> &'a Check {
        c.iter().find(|c| c.id == id).unwrap()
    }

    #[test]
    fn cookie_default_is_version_aware() {
        let new = ff(&[], Some(128));
        assert_eq!(
            get(&new, "cookies.behavior").assessment,
            Assessment::Hardened
        );
        let old = ff(&[], Some(102));
        assert_eq!(
            get(&old, "cookies.behavior").assessment,
            Assessment::Default
        );
        let unknown = ff(&[], None);
        let c = get(&unknown, "cookies.behavior");
        assert_eq!(c.assessment, Assessment::Info);
        assert!(c.version_note.is_some());
    }

    #[test]
    fn clear_on_shutdown_key_moves() {
        let c = ff(
            &[("privacy.sanitize.sanitizeOnShutdown", "true")],
            Some(130),
        );
        assert!(get(&c, "cookies.clear_on_shutdown")
            .version_note
            .as_ref()
            .unwrap()
            .contains("clearOnShutdown_v2"));
        let c = ff(
            &[
                ("privacy.sanitize.sanitizeOnShutdown", "true"),
                ("privacy.clearOnShutdown_v2.cookiesAndStorage", "false"),
            ],
            Some(130),
        );
        assert_eq!(
            get(&c, "cookies.clear_on_shutdown").assessment,
            Assessment::Info
        );
    }

    #[test]
    fn webrtc_disabled_makes_ice_checks_not_applicable() {
        let c = ff(&[("media.peerconnection.enabled", "false")], Some(128));
        assert_eq!(get(&c, "webrtc.enabled").assessment, Assessment::Hardened);
        let d = get(&c, "webrtc.default_address_only");
        assert_eq!(d.assessment, Assessment::NotApplicable);
        assert!(d.recommendation.is_none());
    }

    #[test]
    fn weak_explicit_values() {
        let c = ff(
            &[
                ("network.trr.mode", "5"),
                ("privacy.trackingprotection.fingerprinting.enabled", "false"),
            ],
            Some(128),
        );
        assert_eq!(get(&c, "dns.doh_mode").assessment, Assessment::Weak);
        let f = get(&c, "tracking.fingerprinters");
        assert_eq!(f.assessment, Assessment::Weak);
        assert!(f.recommendation.is_some());
        assert!(get(&c, "tracking.global_privacy_control")
            .recommendation
            .is_some());
    }

    #[test]
    fn fork_defaults_not_judged() {
        let mut r = Resolver::default();
        r.add_status(&SourceStatus::Parsed {
            file: "prefs.js".into(),
        });
        let c = firefox_checks(&Ctx {
            r: &r,
            major: Some(128),
            defaults_known: false,
        });
        let g = get(&c, "tracking.global_privacy_control");
        assert_eq!(g.assessment, Assessment::Info);
        assert!(g.version_note.is_some());
    }

    #[test]
    fn doh_template_is_redacted() {
        let s = redact_doh(Setting::set(
            "dns_over_https.templates",
            "https://dns.example.net/abc123secret{?dns}",
            "Local State",
            None,
        ));
        assert_eq!(s.value(), Some("dns.example.net"));
        assert!(!serde_json::to_string(&s).unwrap().contains("abc123"));
    }
}
