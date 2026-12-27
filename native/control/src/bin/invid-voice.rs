//! Invid Voice Server: `invid-voice [--data <dir>] [--keys <url|file>] [command]`
//!
//! Commands:
//!   (none)                 run the server
//!   setup-code             print the first-run setup code
//!   privilege-key [label]  make a privilege key that grants admin once
//!   reset-panel-password   forget the panel password and print a new setup code
//!   settings               print the settings
//!   set <name> <value>     change a setting without the panel
#![forbid(unsafe_code)]
use invid_control::{
    log,
    runtime::{self, Options, VERSION},
    store,
};
use std::{path::PathBuf, process::ExitCode};

const HELP: &str = "Invid Voice Server

  invid-voice [--data <dir>] [command]

  --data <dir>           where the database, certificate and config live
  --keys <url|file>      Invid's voice pass keys (default: invid.au)

  setup-code             print the first-run setup code
  privilege-key [label]  make a privilege key that grants admin once
  reset-panel-password   forget the panel password and print a new setup code
  panel-url              print the web panel's address on this machine
  settings               print the settings
  set <name> <value>     change a setting, e.g. set clientPort 9000 (restart to apply)
  service status [--json]
                         how the server is run and whether it is running
  service start|stop|restart
                         the Windows service or systemd unit
  service enable|disable start with the machine, or not
  service mode <service|tray> [--user <account>]
                         Windows, elevated: switch how the server runs
  service install --mode <service|tray> [--user <account>]
                         Windows, elevated: used by install.ps1
  service uninstall      Windows, elevated: used by uninstall.ps1
  update check           say whether a newer version is published
  update run [--install] root or SYSTEM: install a newer version if one is due
                         (--install: even with automatic updates off)
  update finish --target <version> --result ok|failed
                         Windows: update.ps1's report after the installer";

/// A value as the settings list prints it.
fn shown(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

fn command(
    data: &std::path::Path,
    command: &str,
    rest: &[String],
) -> Result<ExitCode, Box<dyn std::error::Error>> {
    std::fs::create_dir_all(data)?;
    let db = store::open(&data.join("voice.db"))?;
    match command {
        "setup-code" => match store::setting(&db, "panelPassword")?.is_empty() {
            true => println!("{}", store::secret(&db, "setupCode", || store::token(9))?),
            false => println!("This server is already set up."),
        },
        "privilege-key" => {
            let label = rest.join(" ");
            let label = if label.is_empty() {
                "Command line"
            } else {
                &label
            };
            println!("{}", store::create_privilege_key(&db, label)?.1);
        }
        "reset-panel-password" => {
            store::set(&db, "panelPassword", "")?;
            store::clear_secret(&db, "setupCode")?;
            let code = store::secret(&db, "setupCode", || store::token(9))?;
            println!("Panel password cleared. Setup code: {code}");
            println!("Restart the server, then open the panel to choose a new password.");
        }
        "settings" => {
            use std::io::Write;
            let mut out = std::io::stdout().lock();
            for (name, value) in store::view(&db)? {
                // Whoever reads the list may stop early.
                if writeln!(out, "{name} = {}", shown(&value)).is_err() {
                    break;
                }
            }
        }
        "set" => {
            // The same checks the panel applies.
            let name = rest.first().map_or("", String::as_str);
            let known =
                name == "serverPassword" || store::view(&db)?.iter().any(|(key, _)| *key == name);
            if !known {
                eprintln!("Unknown setting: {name}. Run \"settings\" to list them.");
                return Ok(ExitCode::from(2));
            }
            let mut input = serde_json::Map::new();
            input.insert(name.to_owned(), rest[1..].join(" ").into());
            match store::save_settings(&db, &input) {
                Ok((true, _)) => println!("Saved. Restart the server to apply it."),
                Ok((false, _)) => println!("Saved."),
                Err(problem) => {
                    eprintln!("{problem}");
                    return Ok(ExitCode::from(2));
                }
            }
        }
        other => {
            eprintln!("Unknown command: {other}");
            return Ok(ExitCode::from(2));
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Options only some commands take.
#[derive(Default)]
struct Extra {
    install: bool,
    json: bool,
    pause: bool,
    mode: Option<String>,
    user: Option<String>,
    target: Option<String>,
    result: Option<String>,
}

/// Signed updates: `update check`, and `update run` and `update finish` for
/// the privileged side.
fn update(data: &std::path::Path, rest: &[String], extra: &Extra) -> ExitCode {
    use invid_control::updater;
    if rest.first().map(String::as_str) == Some("finish") {
        return ExitCode::from(updater::finish(
            data,
            extra.target.as_deref(),
            extra.result.as_deref(),
        ));
    }
    let install = extra.install;
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        eprintln!("The update could not start.");
        return ExitCode::FAILURE;
    };
    match rest.first().map(String::as_str) {
        Some("check") => match runtime.block_on(updater::check()) {
            Ok(found) => {
                println!("{found}");
                ExitCode::SUCCESS
            }
            Err(problem) => {
                eprintln!("{problem}");
                ExitCode::FAILURE
            }
        },
        Some("run") => ExitCode::from(runtime.block_on(updater::run(data, install))),
        _ => {
            eprintln!(
                "Usage: invid-voice update check | run [--install] | finish --target <version> --result ok|failed"
            );
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    let mut data: Option<PathBuf> = None;
    let mut keys = std::env::var("INVID_VOICE_KEYS")
        .ok()
        .filter(|keys| !keys.is_empty());
    let mut positional: Vec<String> = Vec::new();
    let mut extra = Extra::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) if name.starts_with("--") => {
                (name.to_owned(), Some(value.to_owned()))
            }
            _ => (arg.clone(), None),
        };
        match name.as_str() {
            "--version" | "-v" => {
                println!("{VERSION}");
                return ExitCode::SUCCESS;
            }
            "--help" | "-h" => {
                println!("{HELP}");
                return ExitCode::SUCCESS;
            }
            "--install" => extra.install = true,
            "--json" => extra.json = true,
            "--pause" => extra.pause = true,
            "--data" | "--keys" | "--mode" | "--user" | "--target" | "--result" => {
                let Some(value) = inline.or_else(|| args.next()) else {
                    eprintln!("{name} needs a value.");
                    return ExitCode::from(2);
                };
                match name.as_str() {
                    "--data" => data = Some(value.into()),
                    "--keys" => keys = Some(value),
                    "--mode" => extra.mode = Some(value),
                    "--user" => extra.user = Some(value),
                    "--target" => extra.target = Some(value),
                    _ => extra.result = Some(value),
                }
            }
            option if option.starts_with('-') && option.len() > 1 => {
                eprintln!("Unknown option: {option}");
                return ExitCode::from(2);
            }
            _ => positional.push(arg),
        }
    }
    let data = data.unwrap_or_else(runtime::default_data_dir);
    let data = std::path::absolute(&data).unwrap_or(data);
    // The installer's checks; they take no data folder of their own.
    if positional.first().map(String::as_str) == Some("upgrade") {
        return ExitCode::from(invid_control::upgrade::command(&positional[1..]));
    }
    if positional.first().map(String::as_str) == Some("service") {
        let options = invid_control::windows::Options {
            data: &data,
            json: extra.json,
            mode: extra.mode.as_deref(),
            user: extra.user.as_deref(),
        };
        let code = invid_control::service::command(&positional[1..], &options);
        // Run from the tray's elevated window: keep it open to read.
        if extra.pause {
            use std::io::Write;
            print!("\nPress Enter to close this window.");
            let _ = std::io::stdout().flush();
            let _ = std::io::stdin().read_line(&mut String::new());
        }
        return ExitCode::from(code);
    }
    if positional.first().map(String::as_str) == Some("update") {
        return update(&data, &positional[1..], &extra);
    }
    // For the installers: it reads what the running server wrote, not the database.
    if positional.first().map(String::as_str) == Some("panel-url") {
        println!("{}", invid_control::panel_address::current(&data));
        return ExitCode::SUCCESS;
    }
    if let Some((name, rest)) = positional.split_first() {
        return command(&data, name, rest).unwrap_or_else(|problem| {
            eprintln!("{problem}");
            ExitCode::FAILURE
        });
    }
    loop {
        match runtime::run(Options {
            data: data.clone(),
            keys: keys.clone(),
        }) {
            // The operator restarted it from the panel, to apply a port or certificate.
            Ok(true) => continue,
            Ok(false) => return ExitCode::SUCCESS,
            Err(problem) => {
                log::error("server", format!("Could not start: {problem}"));
                return ExitCode::FAILURE;
            }
        }
    }
}
