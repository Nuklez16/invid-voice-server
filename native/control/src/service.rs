//! How the server is run: the systemd unit the Linux package installs, or on
//! Windows the service or tray mode (`windows.rs`). On Linux the panel reads
//! the state and may change start at boot when the server runs as root;
//! otherwise it shows the command to run.
use crate::windows::running;
use serde_json::{Value, json};
use std::{collections::HashMap, process::Command};

pub const UNIT: &str = "invid-voice";
const ENABLE: &str = "sudo systemctl enable invid-voice";
const DISABLE: &str = "sudo systemctl disable invid-voice";

#[derive(Debug, PartialEq, Clone, Copy)]
pub struct State {
    pub installed: bool,
    pub state: &'static str,
    /// Starts with the machine; `None` when unknown.
    pub start_at_boot: Option<bool>,
}

impl State {
    pub(crate) fn json(self) -> Value {
        json!({"installed": self.installed, "state": self.state, "startAtBoot": self.start_at_boot})
    }

    pub fn describe(self) -> String {
        if !self.installed {
            return "not installed".into();
        }
        let boot = match self.start_at_boot {
            None => "",
            Some(true) => ", starts with the machine",
            Some(false) => ", does not start with the machine",
        };
        format!("{}{boot}", self.state)
    }
}

const UNKNOWN: State = State {
    installed: false,
    state: "unknown",
    start_at_boot: None,
};

/// `systemctl show --property=LoadState,ActiveState,UnitFileState`.
pub fn parse_show(output: &str) -> State {
    let values: HashMap<&str, &str> = output
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect();
    let loaded = values.get("LoadState").copied().unwrap_or("");
    if loaded.is_empty() || loaded == "not-found" {
        return State {
            state: "stopped",
            ..UNKNOWN
        };
    }
    State {
        installed: true,
        state: match values.get("ActiveState").copied() {
            Some("active" | "reloading") => "running",
            Some("activating") => "starting",
            Some("deactivating") => "stopping",
            Some("inactive") => "stopped",
            Some("failed") => "failed",
            _ => "unknown",
        },
        start_at_boot: match values.get("UnitFileState").copied() {
            Some("enabled" | "enabled-runtime") => Some(true),
            Some("disabled" | "masked") => Some(false),
            _ => None,
        },
    }
}

fn systemctl() -> &'static str {
    match std::path::Path::new("/usr/bin/systemctl").exists() {
        true => "/usr/bin/systemctl",
        false => "/bin/systemctl",
    }
}

pub fn state() -> State {
    if !cfg!(target_os = "linux") {
        return UNKNOWN;
    }
    let shown = Command::new(systemctl())
        .args([
            "show",
            UNIT,
            "--property=LoadState,ActiveState,UnitFileState",
        ])
        .output();
    match shown {
        Ok(shown) if shown.status.success() || !shown.stdout.is_empty() => {
            parse_show(&String::from_utf8_lossy(&shown.stdout))
        }
        _ => UNKNOWN,
    }
}

fn root() -> bool {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let uid = status.lines().find_map(|line| line.strip_prefix("Uid:"));
    uid.and_then(|ids| ids.split_whitespace().nth(1)) == Some("0")
}

/// What the panel shows of how the server is run.
pub fn info() -> Value {
    if cfg!(windows) {
        return crate::windows::info();
    }
    let service = state();
    let linux = cfg!(target_os = "linux");
    let boot = (linux && service.installed)
        .then(|| json!({"canChange": root(), "enableCommand": ENABLE, "disableCommand": DISABLE}));
    json!({"platform": if cfg!(windows) { "windows" } else { std::env::consts::OS }, "running": running(),
        "packaged": linux && service.installed, "mode": null, "user": null, "service": service.json(),
        "switchTo": null, "boot": boot, "lastSwitch": null})
}

/// Start at boot, when this process may (run as root); otherwise says which
/// command to run. The error is the status and the message.
pub fn set_start_at_boot(enabled: bool) -> Result<(), (u16, String)> {
    if !cfg!(target_os = "linux") {
        return Err((409, "On Windows the mode decides this: a service starts with the machine, the tray when you sign in.".into()));
    }
    if !state().installed {
        return Err((409, format!("The systemd unit {UNIT} is not installed.")));
    }
    if !root() {
        return Err((
            409,
            format!(
                "The server's account may not change that. Run: {}",
                if enabled { ENABLE } else { DISABLE }
            ),
        ));
    }
    let (verb, doing) = if enabled {
        ("enable", "Enabling the service")
    } else {
        ("disable", "Disabling the service")
    };
    match Command::new(systemctl()).args([verb, UNIT]).output() {
        Ok(ran) if ran.status.success() => Ok(()),
        Ok(ran) => Err((
            500,
            format!(
                "{doing} failed: {}",
                String::from_utf8_lossy(&ran.stderr).trim()
            ),
        )),
        Err(problem) => Err((500, format!("{doing} failed: {problem}"))),
    }
}

/// The panel's switch between service and tray mode: Windows only. The
/// error is the status and the message.
pub fn request_mode_switch(target: &str, client_port: u16) -> Result<&'static str, (u16, String)> {
    if cfg!(windows) {
        return crate::windows::request_mode_switch(target, client_port).map(|mode| mode.name());
    }
    match target {
        "service" | "tray" => Err((
            409,
            "This server cannot switch to that mode from here.".into(),
        )),
        _ => Err((400, "Unknown mode.".into())),
    }
}

/// `invid-voice service <action>`. Returns the exit code.
pub fn command(args: &[String], options: &crate::windows::Options) -> u8 {
    if cfg!(windows) {
        return crate::windows::command(args, options);
    }
    let as_json = options.json;
    let action = args.first().map_or("status", String::as_str);
    if !cfg!(target_os = "linux") {
        eprintln!("Service management is for the Windows and Linux packages.");
        return 1;
    }
    if action == "status" {
        let service = state();
        match as_json {
            true => println!(
                "{:#}",
                json!({"platform": "linux", "service": service.json()})
            ),
            false => println!("systemd unit {UNIT}: {}", service.describe()),
        }
        return 0;
    }
    if !["start", "stop", "restart", "enable", "disable"].contains(&action) {
        eprintln!(
            "On Linux the installer sets up the systemd unit; \"service {action}\" is for Windows."
        );
        return 1;
    }
    if !root() {
        eprintln!("This needs root. Run: sudo systemctl {action} {UNIT}");
        return 1;
    }
    match Command::new(systemctl()).args([action, UNIT]).status() {
        Ok(ran) if ran.success() => 0,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systemctl_output_becomes_a_state() {
        let running = parse_show("LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n");
        assert_eq!(
            running,
            State {
                installed: true,
                state: "running",
                start_at_boot: Some(true)
            }
        );
        assert_eq!(running.describe(), "running, starts with the machine");
        let stopped =
            parse_show("LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n");
        assert_eq!(
            stopped.describe(),
            "stopped, does not start with the machine"
        );
        assert_eq!(
            parse_show("LoadState=loaded\nActiveState=failed\nUnitFileState=static\n").describe(),
            "failed"
        );
        assert_eq!(
            parse_show("LoadState=loaded\nActiveState=odd\n").state,
            "unknown"
        );
        let missing = parse_show("LoadState=not-found\nActiveState=inactive\nUnitFileState=\n");
        assert_eq!(
            (missing.installed, missing.describe().as_str()),
            (false, "not installed")
        );
        assert!(!parse_show("").installed);
    }
}
