mod audit;
mod commands;
mod detect;
mod findings;
mod profile;
mod util;

use anyhow::Result;
use audit::engine::{Env, UsageError};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{generate, Shell};
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;
use util::config::AppConfig;
use util::output::OutputOpts;
use util::xdg::XdgPaths;

#[derive(Parser, Debug)]
#[command(
    name = "browserprivacy",
    author = "r3dg0d",
    version,
    about = "Read-only privacy auditor for Chromium- and Firefox-family profiles on Linux",
    long_about = "Audits WebRTC, DNS-over-HTTPS, proxy, cookie policy, tracking protection, \
telemetry, enterprise policies, site permission counts and extension permissions of \
Chromium-family (Chrome, Chromium, Brave, Edge, Vivaldi, Helium, …) and Firefox-family \
(Firefox, LibreWolf, Zen, Floorp, Tor/Mullvad Browser, …) profiles.\n\n\
NEVER extracts passwords, auth tokens, session cookies, or credentials. \
Login Data / key4.db / logins.json / cookies DB values are skipped by design. \
Never writes to browser profiles; `suggest` produces a file for you to review and apply.\n\n\
Exit codes: 0 ok, 1 error, 2 usage error, 3 `report` found something that needs attention."
)]
struct Cli {
    /// Machine-readable JSON on stdout
    #[arg(long, global = true)]
    json: bool,
    #[arg(long, short = 'v', global = true)]
    verbose: bool,
    #[arg(long, short = 'q', global = true)]
    quiet: bool,
    #[arg(long, global = true, env = "BROWSERPRIVACY_CONFIG")]
    config: Option<PathBuf>,
    /// Describe what would be done; write nothing
    #[arg(long, global = true)]
    dry_run: bool,
    /// Include site names (permission exceptions, extension host patterns); redacted by default
    #[arg(long, global = true)]
    show_sites: bool,
    /// Only these profiles: profile id (helium/Default), browser id (helium) or profile path. Repeatable.
    #[arg(long = "profile", global = true, value_name = "SELECTOR")]
    profiles: Vec<String>,
    /// Extra Chromium user-data dir or Firefox profile root to audit. Repeatable.
    #[arg(long = "user-data-dir", global = true, value_name = "DIR")]
    user_data_dirs: Vec<PathBuf>,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Audit profiles (default). JSON: array of per-profile audits (schema_version 2)
    Audit,
    /// List discovered browser profiles
    #[command(name = "list-profiles")]
    ListProfiles,
    /// List browser installations (user-data dirs / profile roots), versions and policy locations
    Browsers,
    /// Full report. JSON: privsec.report/v1 envelope
    Report,
    /// Compare the settings of two profiles
    Compare {
        /// First profile (id, browser id with one profile, or path)
        a: String,
        /// Second profile
        b: String,
    },
    /// Write hardening suggestions as policies.json or user.js for you to review (never applied)
    Suggest(commands::suggest::SuggestArgs),
    /// Generate shell completions
    Completions {
        #[arg(value_enum)]
        shell: Shell,
    },
}

fn init_tracing(verbose: bool, quiet: bool) {
    let level = if quiet {
        "error"
    } else if verbose {
        "debug"
    } else {
        "info"
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level)),
        )
        .with_writer(std::io::stderr)
        .try_init();
}

fn run(cli: Cli) -> Result<ExitCode> {
    let out = OutputOpts {
        json: cli.json,
        quiet: cli.quiet,
        verbose: cli.verbose,
    };
    let command = cli.command.unwrap_or(Commands::Audit);
    if let Commands::Completions { shell } = command {
        let mut cmd = Cli::command();
        generate(shell, &mut cmd, "browserprivacy", &mut io::stdout());
        return Ok(ExitCode::SUCCESS);
    }

    // Only the config file location is resolved; no directories are created.
    let cfg_path = match cli.config.clone() {
        Some(p) => Some(p),
        None => XdgPaths::new().ok().map(|p| p.default_config_file()),
    };
    let cfg = AppConfig::load(cfg_path.as_deref())?;
    let sysroot = std::env::var_os("BROWSERPRIVACY_SYSROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(&cfg.system_root));
    let env = Env {
        cfg,
        cli_roots: cli.user_data_dirs.clone(),
        selectors: cli.profiles.clone(),
        opts: profile::types::AuditOptions {
            show_sites: cli.show_sites,
            sysroot,
        },
    };
    match command {
        Commands::Audit => commands::audit::run(&out, &env, cli.dry_run)?,
        Commands::ListProfiles => commands::list_profiles::run(&out, &env)?,
        Commands::Browsers => commands::browsers::run(&out, &env)?,
        Commands::Report => {
            if commands::report::run(&out, &env, cli.dry_run)? {
                return Ok(ExitCode::from(3));
            }
        }
        Commands::Compare { a, b } => commands::compare::run(&out, &env, &a, &b)?,
        Commands::Suggest(args) => commands::suggest::run(&out, &env, &args, cli.dry_run)?,
        Commands::Completions { .. } => unreachable!(),
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_tracing(cli.verbose, cli.quiet);
    let json = cli.json;
    match run(cli) {
        Ok(c) => c,
        Err(e) => {
            let usage = e.downcast_ref::<UsageError>().is_some();
            if json {
                println!(
                    "{}",
                    serde_json::json!({"schema_version": 1, "error": {
                        "code": if usage { "usage" } else { "error" },
                        "message": format!("{e:#}")}})
                );
            }
            eprintln!("error: {e:#}");
            ExitCode::from(if usage { 2 } else { 1 })
        }
    }
}
