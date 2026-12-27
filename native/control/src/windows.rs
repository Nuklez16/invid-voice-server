//! Windows: how the installed server is run, and switching that. A port of
//! the 1.0.0 `src/service.ts`, which the scripts in packaging/windows call.
//!
//! Two modes, chosen at install and switchable later:
//!   service  a Windows service (InvidVoiceServer, run by WinSW as
//!            LocalSystem); the tray icon only watches and controls it
//!   tray     the tray icon runs the server itself, hidden, as the signed-in
//!            user, for as long as they are signed in
//!
//! Every outside program is called with an argument list, never a shell
//! string, by full path under System32. The pure parts (parsing, the task
//! definitions, the files) are built and tested on every platform; the rest
//! does anything only on Windows.
//!
//! Files, in the program folder, so only administrators can change them:
//!   run-mode.json      the chosen mode and the account it is for
//!   state\switch.json  a switch the panel asked for, and how it went; the
//!                      helper takes nothing from it but the target's name,
//!                      a fresh timestamp and a port number
//!   state\update.json  the update task's status (updater.rs)
//!   state\panel.json   where the service's web panel is (panel_address.rs)
use crate::service::State;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    io::Read,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub const SERVICE_ID: &str = "InvidVoiceServer";
pub const TASK_FOLDER: &str = "\\Invid Voice Server\\";
pub const SWITCH_TASK: &str = "\\Invid Voice Server\\Switch mode";
/// Checks for and installs updates as SYSTEM, every 6 hours and after boot.
pub const UPDATE_TASK: &str = "\\Invid Voice Server\\Update";
/// Start, stop and query the service; nothing that changes its configuration.
const SERVICE_CONTROL_RIGHTS: &str = "CCLCSWRPWPLORC";
const SYSTEM_SID: &str = "S-1-5-18";
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
/// How long a switch request stays valid for the helper.
const REQUEST_TTL_MS: i64 = 5 * 60_000;
/// Windows 10 1809 and Server 2019: conhost has --headless from here.
const HEADLESS_BUILD: u32 = 17763;

fn now() -> i64 {
    crate::certificate::now()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Service,
    Tray,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::Service => "service",
            Mode::Tray => "tray",
        }
    }

    pub fn parse(text: &str) -> Option<Mode> {
        match text {
            "service" => Some(Mode::Service),
            "tray" => Some(Mode::Tray),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Where things are

/// A Windows path from a folder and the names below it.
fn join(base: &str, parts: &[&str]) -> String {
    let mut path = base.trim_end_matches('\\').to_owned();
    for part in parts {
        path.push('\\');
        path.push_str(part);
    }
    path
}

/// The installed program folder and what is in it.
#[derive(Clone, Debug, PartialEq)]
pub struct Layout {
    pub prefix: String,
    pub program: String,
    pub cli: String,
    pub wrapper: String,
    pub mode_file: String,
    pub state_dir: String,
    pub switch_file: String,
    pub update_status: String,
    pub panel_file: String,
    pub tray_script: String,
    pub update_script: String,
}

pub fn layout(prefix: &str) -> Layout {
    let at = |parts: &[&str]| join(prefix, parts);
    Layout {
        prefix: prefix.trim_end_matches('\\').to_owned(),
        program: at(&["invid-voice.exe"]),
        cli: at(&["invid-voice.cmd"]),
        wrapper: at(&["invid-voice-service.exe"]),
        mode_file: at(&["run-mode.json"]),
        state_dir: at(&["state"]),
        switch_file: at(&["state", "switch.json"]),
        update_status: at(&["state", "update.json"]),
        panel_file: at(&["state", "panel.json"]),
        tray_script: at(&["tray", "tray.ps1"]),
        update_script: at(&["update.ps1"]),
    }
}

/// The program folder when this program was installed from the Windows
/// package (the service wrapper and the tray beside it), else `None`.
pub fn installed() -> Option<Layout> {
    if !cfg!(windows) {
        return None;
    }
    let program = std::env::current_exe().ok()?;
    let layout = layout(program.parent()?.to_str()?);
    let present = |path: &str| Path::new(path).is_file();
    (present(&layout.wrapper) && present(&layout.tray_script)).then_some(layout)
}

fn system_root() -> String {
    std::env::var("SystemRoot")
        .ok()
        .filter(|root| !root.is_empty())
        .unwrap_or_else(|| "C:\\Windows".into())
}

pub(crate) fn system32(name: &str) -> String {
    join(&system_root(), &["System32", name])
}

fn powershell_at(root: &str) -> String {
    join(
        root,
        &["System32", "WindowsPowerShell", "v1.0", "powershell.exe"],
    )
}

/// How this process was started: the service definition and the tray set
/// INVID_VOICE_RUN.
pub fn running() -> &'static str {
    match std::env::var("INVID_VOICE_RUN").as_deref() {
        Ok("service") => "service",
        Ok("tray") => "tray",
        _ => "manual",
    }
}

// ---------------------------------------------------------------------------
// Pure helpers

/// `S-1-<authority>-<sub>…`, as Windows writes a SID.
pub fn is_sid(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("S-1-") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    (2..=15).contains(&parts.len())
        && (parts.iter()).all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModeFile {
    pub mode: Mode,
    /// The Windows account the tray runs or controls the server for.
    pub user_sid: Option<String>,
    pub user_name: Option<String>,
}

fn json_text(text: &str) -> Option<Value> {
    serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()
}

pub fn parse_mode_file(text: &str) -> Option<ModeFile> {
    let data = json_text(text)?;
    Some(ModeFile {
        mode: Mode::parse(data["mode"].as_str()?)?,
        user_sid: (data["userSid"].as_str())
            .filter(|sid| is_sid(sid))
            .map(str::to_owned),
        user_name: (data["userName"].as_str())
            .filter(|name| name.encode_utf16().count() <= 256)
            .map(str::to_owned),
    })
}

pub fn format_mode_file(mode: &ModeFile) -> String {
    let text = serde_json::to_string_pretty(mode).unwrap_or_default();
    format!("{text}\r\n")
}

/// A switch the panel asked for, and how it went.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Switch {
    pub state: &'static str,
    pub target: Mode,
    pub message: String,
    pub at: i64,
    /// The app port to watch, from the server that asked, so the SYSTEM
    /// helper never opens the database.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_port: Option<u16>,
}

pub fn parse_switch(text: &str) -> Option<Switch> {
    let data = json_text(text)?;
    let state = ["requested", "working", "done", "failed"]
        .into_iter()
        .find(|state| data["state"] == *state)?;
    let at = data["at"].as_f64().filter(|at| at.is_finite())?;
    let port = data["clientPort"]
        .as_u64()
        .filter(|port| (1..=65535).contains(port));
    Some(Switch {
        state,
        target: Mode::parse(data["target"].as_str()?)?,
        message: data["message"]
            .as_str()
            .unwrap_or("")
            .chars()
            .take(1000)
            .collect(),
        at: at as i64,
        client_port: port.map(|port| port as u16),
    })
}

/// A request the helper should act on: asked for recently and not yet taken up.
pub fn pending_request(switch: Option<&Switch>, now: i64) -> Option<Mode> {
    let switch = switch.filter(|switch| switch.state == "requested")?;
    let age = now - switch.at;
    ((-60_000..=REQUEST_TTL_MS).contains(&age)).then_some(switch.target)
}

/// The number after `label :` on the line that starts with the label.
fn number_after(output: &str, label: &str) -> Option<u32> {
    output.lines().find_map(|line| {
        let rest = line.trim_start().strip_prefix(label)?;
        let rest = rest.trim_start().strip_prefix(':')?.trim_start();
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        digits.parse().ok()
    })
}

/// Whether `code` appears as a number of its own in the text.
fn mentions(output: &str, code: &str) -> bool {
    output.match_indices(code).any(|(at, _)| {
        let before = output[..at].chars().next_back();
        let after = output[at + code.len()..].chars().next();
        !before.is_some_and(|c| c.is_ascii_alphanumeric())
            && !after.is_some_and(|c| c.is_ascii_alphanumeric())
    })
}

/// `sc.exe query` (the numbers are the same in every language). 1060: no
/// such service.
pub fn parse_sc_query(output: &str, code: i32) -> State {
    if code == 1060 || mentions(output, "1060") {
        return State {
            installed: false,
            state: "stopped",
            start_at_boot: None,
        };
    }
    let Some(state) = number_after(output, "STATE") else {
        return State {
            installed: code == 0,
            state: "unknown",
            start_at_boot: None,
        };
    };
    State {
        installed: true,
        state: match state {
            1 => "stopped",
            2 | 5 => "starting",
            3 | 6 => "stopping",
            4 => "running",
            7 => "paused",
            _ => "unknown",
        },
        start_at_boot: None,
    }
}

/// `sc.exe qc`: START_TYPE 2 is automatic, 3 on demand, 4 disabled.
pub fn parse_sc_start_type(output: &str) -> Option<bool> {
    number_after(output, "START_TYPE").map(|kind| kind <= 2)
}

/// The process runs with an administrator's (high) or SYSTEM integrity
/// level: `whoami /groups /fo csv /nh`.
pub fn elevated_from_whoami(output: &str) -> bool {
    output.contains("\"S-1-16-12288\"") || output.contains("\"S-1-16-16384\"")
}

/// The service's DACL (only the D: part, so `sc sdset` never touches the
/// SACL, owner or group) with an allow entry for the account added once.
pub fn grant_service_control(sddl: &str, sid: &str) -> Result<String, String> {
    if !is_sid(sid) {
        return Err(format!("Not a SID: {sid}"));
    }
    let text = sddl.trim();
    let start = (text.find("D:")).ok_or("The service's security descriptor has no DACL.")?;
    let dacl = &text[start..];
    let dacl = dacl.find("S:").map_or(dacl, |end| &dacl[..end]);
    let ace = format!("(A;;{SERVICE_CONTROL_RIGHTS};;;{sid})");
    Ok(match dacl.contains(&ace) {
        true => dacl.to_owned(),
        false => format!("{dacl}{ace}"),
    })
}

/// The task names in `schtasks /query /fo csv /nh` that are in our folder.
pub fn our_tasks(csv: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for line in csv.lines() {
        let Some(name) = line
            .strip_prefix('"')
            .and_then(|rest| rest.split('"').next())
        else {
            continue;
        };
        if name.starts_with(TASK_FOLDER) && !found.iter().any(|seen| seen == name) {
            found.push(name.to_owned());
        }
    }
    found
}

/// `reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v CurrentBuildNumber`.
pub fn parse_build(output: &str) -> Option<u32> {
    let line = output
        .lines()
        .find(|line| line.contains("CurrentBuildNumber"))?;
    line.split_whitespace().last()?.parse().ok()
}

fn xml(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' | '<' | '>' | '"' | '\'' => out.push_str(&format!("&#{};", c as u32)),
            _ => out.push(c),
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq)]
pub enum RunAs {
    System,
    /// The account whose desktop it runs on, only while they are signed in.
    User(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Schedule {
    pub boot_delay: &'static str,
    pub every: &'static str,
    pub random_delay: &'static str,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Task {
    pub description: &'static str,
    pub run_as: RunAs,
    pub command: String,
    pub arguments: String,
    pub working_directory: String,
    /// ISO 8601 duration; PT0S is no limit.
    pub time_limit: &'static str,
    /// Also run after boot, then every few hours. Without it, only when asked.
    pub schedule: Option<Schedule>,
}

/// A Task Scheduler definition, for `schtasks /create /xml` (as UTF-16).
pub fn task_xml(task: &Task) -> Result<String, String> {
    // Only SYSTEM (the service, in service mode) and administrators may see,
    // change or run it.
    let sddl = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";
    let principal = match &task.run_as {
        RunAs::System => {
            format!("<UserId>{SYSTEM_SID}</UserId><RunLevel>HighestAvailable</RunLevel>")
        }
        RunAs::User(sid) if is_sid(sid) => format!(
            "<UserId>{sid}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel>"
        ),
        RunAs::User(sid) => return Err(format!("Not a SID: {sid}")),
    };
    let mut lines = vec![
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>".to_owned(),
        "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
            .to_owned(),
        format!(
            "  <RegistrationInfo><Description>{}</Description><SecurityDescriptor>{sddl}</SecurityDescriptor></RegistrationInfo>",
            xml(task.description)
        ),
    ];
    if let Some(schedule) = &task.schedule {
        lines.push("  <Triggers>".into());
        lines.push(format!(
            "    <BootTrigger><Delay>{}</Delay></BootTrigger>",
            schedule.boot_delay
        ));
        lines.push(format!(
            "    <TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary><Repetition><Interval>{}</Interval></Repetition><RandomDelay>{}</RandomDelay></TimeTrigger>",
            schedule.every, schedule.random_delay
        ));
        lines.push("  </Triggers>".into());
    }
    lines.push(format!(
        "  <Principals><Principal id=\"Author\">{principal}</Principal></Principals>"
    ));
    lines.push("  <Settings>".into());
    for setting in [
        "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
        "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
        "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>",
        "<AllowStartOnDemand>true</AllowStartOnDemand>",
    ] {
        lines.push(format!("    {setting}"));
    }
    if task.schedule.is_some() {
        lines.push("    <StartWhenAvailable>true</StartWhenAvailable>".into());
        lines.push("    <RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable>".into());
    }
    lines.push("    <AllowHardTerminate>true</AllowHardTerminate>".into());
    lines.push("    <Enabled>true</Enabled>".into());
    lines.push(format!(
        "    <ExecutionTimeLimit>{}</ExecutionTimeLimit>",
        task.time_limit
    ));
    lines.push("    <Priority>4</Priority>".into());
    lines.push("  </Settings>".into());
    lines.push(format!(
        "  <Actions Context=\"Author\"><Exec><Command>{}</Command><Arguments>{}</Arguments><WorkingDirectory>{}</WorkingDirectory></Exec></Actions>",
        xml(&task.command),
        xml(&task.arguments),
        xml(&task.working_directory)
    ));
    lines.push("</Task>".into());
    lines.push(String::new());
    Ok(lines.join("\r\n"))
}

/// UTF-16, little-endian, with its byte order mark.
pub fn utf16(text: &str) -> Vec<u8> {
    let mut bytes = vec![0xff, 0xfe];
    bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    bytes
}

/// The hidden tray launch. From build 17763 a headless console, so nothing
/// flashes on screen; before that (or when the build is unknown) PowerShell
/// hides its own window. install.ps1 does the same.
pub fn tray_launch(layout: &Layout, root: &str, build: u32) -> (String, String) {
    let powershell = powershell_at(root);
    let script = format!(
        "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -STA -File \"{}\"",
        layout.tray_script
    );
    if build < HEADLESS_BUILD {
        return (powershell, script);
    }
    (
        join(root, &["System32", "conhost.exe"]),
        format!("--headless \"{powershell}\" {script}"),
    )
}

pub fn tray_task_name(sid: &str) -> String {
    format!("{TASK_FOLDER}Tray {sid}")
}

pub fn switch_task(layout: &Layout) -> Task {
    Task {
        description: "Switches Invid Voice Server between service and tray mode when the web panel asks. Runs nothing else.",
        run_as: RunAs::System,
        command: layout.program.clone(),
        arguments: "service run-switch".into(),
        working_directory: layout.prefix.clone(),
        time_limit: "PT15M",
        schedule: None,
    }
}

/// Runs update.ps1 from outside the program folder's processes: the
/// installer it starts stops everything running from there. Working in
/// System32, so the program folder is free to be moved aside.
pub fn update_task(layout: &Layout, root: &str) -> Task {
    Task {
        description: "Checks for Invid Voice Server updates and installs them. Runs every 6 hours, after boot, and when the panel or tray asks.",
        run_as: RunAs::System,
        command: powershell_at(root),
        arguments: format!(
            "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{}\"",
            layout.update_script
        ),
        working_directory: join(root, &["System32"]),
        time_limit: "PT1H",
        schedule: Some(Schedule {
            boot_delay: "PT15M",
            every: "PT6H",
            random_delay: "PT1H",
        }),
    }
}

pub fn tray_task(layout: &Layout, sid: &str, root: &str, build: u32) -> Task {
    let (command, arguments) = tray_launch(layout, root, build);
    Task {
        description: "Starts the Invid Voice Server tray icon on this account's desktop.",
        run_as: RunAs::User(sid.to_owned()),
        command,
        arguments,
        working_directory: layout.prefix.clone(),
        time_limit: "PT0S",
        schedule: None,
    }
}

/// How to run the command line from an elevated PowerShell.
pub fn elevated_command(layout: Option<&Layout>, args: &str) -> String {
    match layout {
        Some(layout) => format!("& \"{}\" {args}", layout.program),
        None => format!("invid-voice {args}"),
    }
}

/// PowerShell's -EncodedCommand: the script as UTF-16LE in base64.
pub fn encoded_command(script: &str) -> String {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    STANDARD.encode(bytes)
}

// ---------------------------------------------------------------------------
// Running things

pub struct Ran {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Ran {
    /// The last lines of what it said, for a message.
    pub fn tail(&self, lines: usize) -> String {
        let said = match self.stderr.trim().is_empty() {
            true => self.stdout.trim(),
            false => self.stderr.trim(),
        };
        let last: Vec<&str> = said.lines().rev().take(lines).collect();
        last.into_iter().rev().collect::<Vec<_>>().join(" ")
    }
}

/// Runs a program hidden, with its output captured, ending it after `limit`.
/// `input` reaches it as INVID_VOICE_INPUT, never on its command line.
pub fn run(file: &str, args: &[&str], input: Option<&str>, limit: Duration) -> Ran {
    let mut command = Command::new(file);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(input) = input {
        command.env("INVID_VOICE_INPUT", input);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(problem) => {
            return Ran {
                code: -1,
                stdout: String::new(),
                stderr: format!("{file}: {problem}"),
            };
        }
    };
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        pipe.map(|mut pipe| {
            std::thread::spawn(move || {
                let mut bytes = Vec::new();
                let _ = pipe.read_to_end(&mut bytes);
                String::from_utf8_lossy(&bytes).into_owned()
            })
        })
    };
    let stdout = drain(child.stdout.take().map(|pipe| Box::new(pipe) as _));
    let stderr = drain(child.stderr.take().map(|pipe| Box::new(pipe) as _));
    let deadline = Instant::now() + limit;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let text = |reader: Option<std::thread::JoinHandle<String>>| {
        reader
            .and_then(|reader| reader.join().ok())
            .unwrap_or_default()
    };
    Ran {
        code: status.unwrap_or(-1),
        stdout: text(stdout),
        stderr: text(stderr),
    }
}

const SHORT: Duration = Duration::from_secs(15);
const NORMAL: Duration = Duration::from_secs(60);
const LONG: Duration = Duration::from_secs(120);

fn must(file: &str, args: &[&str], what: &str, limit: Duration) -> Result<Ran, String> {
    let ran = run(file, args, None, limit);
    match ran.code {
        0 => Ok(ran),
        code => Err(format!("{what} failed ({code}): {}", ran.tail(3))),
    }
}

fn sc(args: &[&str], limit: Duration) -> Ran {
    run(&system32("sc.exe"), args, None, limit)
}

fn schtasks(args: &[&str], limit: Duration) -> Ran {
    run(&system32("schtasks.exe"), args, None, limit)
}

/// A fixed script, its only input in an environment variable.
pub(crate) fn powershell(script: &str, input: &str, limit: Duration) -> Ran {
    let encoded = encoded_command(script);
    let args = [
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-EncodedCommand",
        &encoded,
    ];
    run(&powershell_at(&system_root()), &args, Some(input), limit)
}

pub fn port_open(port: u16) -> bool {
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    std::net::TcpStream::connect_timeout(&address, Duration::from_secs(1)).is_ok()
}

fn wait_for(mut check: impl FnMut() -> bool, limit: Duration, every: Duration) -> bool {
    let until = Instant::now() + limit;
    loop {
        if check() {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(every);
    }
}

const UNKNOWN: State = State {
    installed: false,
    state: "unknown",
    start_at_boot: None,
};

pub fn service_state() -> State {
    if !cfg!(windows) {
        return UNKNOWN;
    }
    let query = sc(&["query", SERVICE_ID], SHORT);
    let parsed = parse_sc_query(&format!("{}{}", query.stdout, query.stderr), query.code);
    if !parsed.installed {
        return parsed;
    }
    let config = sc(&["qc", SERVICE_ID], SHORT);
    State {
        start_at_boot: parse_sc_start_type(&config.stdout),
        ..parsed
    }
}

/// Whether this process runs elevated, or as SYSTEM.
pub fn is_elevated() -> bool {
    let ran = run(
        &system32("whoami.exe"),
        &["/groups", "/fo", "csv", "/nh"],
        None,
        SHORT,
    );
    ran.code == 0 && elevated_from_whoami(&ran.stdout)
}

/// The build number Windows reports, or 0 when it cannot be read.
fn windows_build() -> u32 {
    let ran = run(
        &system32("reg.exe"),
        &[
            "query",
            "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
            "/v",
            "CurrentBuildNumber",
        ],
        None,
        SHORT,
    );
    parse_build(&ran.stdout).unwrap_or(0)
}

const RESOLVE_ACCOUNT: &str = "$v = $env:INVID_VOICE_INPUT
if ($v -match '^S-1-[0-9-]+$') { $s = New-Object System.Security.Principal.SecurityIdentifier($v) }
else { $s = (New-Object System.Security.Principal.NTAccount($v)).Translate([System.Security.Principal.SecurityIdentifier]) }
$s.Value
try { $s.Translate([System.Security.Principal.NTAccount]).Value } catch { $v }";

const SIGNED_IN: &str = "$sid = $env:INVID_VOICE_INPUT
$found = $false
foreach ($p in @(Get-CimInstance Win32_Process -Filter \"Name='explorer.exe'\")) {
  $owner = Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid
  if ($owner.Sid -eq $sid) { $found = $true }
}
if ($found) { 'yes' } else { 'no' }";

/// An account's SID and name, from either.
pub fn resolve_account(input: &str) -> Result<(String, String), String> {
    let ran = powershell(RESOLVE_ACCOUNT, input, Duration::from_secs(30));
    let mut lines = ran.stdout.lines().map(str::trim);
    let sid = lines.next().unwrap_or("").to_owned();
    let name = lines.next().unwrap_or("").to_owned();
    if ran.code != 0 || !is_sid(&sid) {
        return Err(format!("Windows does not know the account \"{input}\"."));
    }
    Ok((sid, if name.is_empty() { input.into() } else { name }))
}

pub fn is_signed_in(sid: &str) -> bool {
    powershell(SIGNED_IN, sid, Duration::from_secs(30))
        .stdout
        .trim()
        == "yes"
}

pub fn read_mode_file(layout: &Layout) -> Option<ModeFile> {
    parse_mode_file(&std::fs::read_to_string(&layout.mode_file).ok()?)
}

fn write_mode_file(layout: &Layout, mode: &ModeFile) -> Result<(), String> {
    std::fs::write(&layout.mode_file, format_mode_file(mode))
        .map_err(|problem| format!("Writing {} failed: {problem}", layout.mode_file))
}

pub fn read_switch(layout: &Layout) -> Option<Switch> {
    parse_switch(&std::fs::read_to_string(&layout.switch_file).ok()?)
}

fn write_switch(layout: &Layout, switch: &Switch) -> std::io::Result<()> {
    std::fs::create_dir_all(&layout.state_dir)?;
    let text = serde_json::to_string(switch).map_err(std::io::Error::other)?;
    std::fs::write(&layout.switch_file, format!("{text}\r\n"))
}

/// Junctions, symbolic links and other name-surrogate reparse points under a
/// folder. `icacls /setowner /T` and `/reset /T` would follow them out of the
/// folder, so their presence stops the permission repair before it starts.
pub fn find_links(dir: &Path, limit: usize) -> std::io::Result<Vec<String>> {
    let mut found = Vec::new();
    if std::fs::symlink_metadata(dir)?.is_symlink() {
        return Ok(vec![dir.display().to_string()]);
    }
    let mut todo = vec![dir.to_path_buf()];
    while let Some(at) = todo.pop() {
        for entry in std::fs::read_dir(&at)? {
            if found.len() >= limit {
                return Ok(found);
            }
            let path = entry?.path();
            let kind = std::fs::symlink_metadata(&path)?.file_type();
            if kind.is_symlink() {
                found.push(path.display().to_string());
            } else if kind.is_dir() {
                todo.push(path);
            }
        }
    }
    Ok(found)
}

// ---------------------------------------------------------------------------
// Putting a mode in place (elevated: the installer, an administrator's
// command line, or the switch helper running as SYSTEM)

pub struct Context<'a> {
    pub layout: Layout,
    pub data: String,
    /// The app's TLS port: open means a server is up.
    pub client_port: u16,
    pub say: &'a dyn Fn(&str),
}

fn server_up(context: &Context, limit: Duration) -> bool {
    wait_for(
        || port_open(context.client_port),
        limit,
        Duration::from_millis(1500),
    )
}

fn server_down(context: &Context, limit: Duration) -> bool {
    wait_for(
        || !port_open(context.client_port),
        limit,
        Duration::from_secs(1),
    )
}

fn stop_service() -> Result<(), String> {
    let state = service_state();
    if !state.installed || state.state == "stopped" {
        return Ok(());
    }
    sc(&["stop", SERVICE_ID], Duration::from_secs(30));
    let stopped = wait_for(
        || service_state().state == "stopped",
        Duration::from_secs(45),
        Duration::from_secs(1),
    );
    match stopped {
        true => Ok(()),
        false => Err("The service did not stop within 45 seconds.".into()),
    }
}

/// Starts the service; already running is fine (sc.exe 1056).
fn start_service() -> Result<(), String> {
    let ran = sc(&["start", SERVICE_ID], Duration::from_secs(30));
    match ran.code {
        0 | 1056 => Ok(()),
        code => Err(format!(
            "Starting the service failed ({code}): {}",
            ran.tail(3)
        )),
    }
}

/// Registers a task from its definition. The file is written in the
/// program's state folder, which only administrators can change.
fn create_task(layout: &Layout, name: &str, task: &Task) -> Result<(), String> {
    let definition = task_xml(task)?;
    let token = crate::store::token(6).map_err(|problem| problem.to_string())?;
    std::fs::create_dir_all(&layout.state_dir)
        .map_err(|problem| format!("Making {} failed: {problem}", layout.state_dir))?;
    let file = join(&layout.state_dir, &[&format!("task-{token}.xml")]);
    std::fs::write(&file, utf16(&definition))
        .map_err(|problem| format!("Writing the task {name} failed: {problem}"))?;
    let made = must(
        &system32("schtasks.exe"),
        &["/Create", "/TN", name, "/XML", &file, "/F"],
        &format!("Registering the task {name}"),
        NORMAL,
    );
    let _ = std::fs::remove_file(&file);
    made.map(drop)
}

/// Starts the tray on the account's desktop (they must be signed in), unelevated.
pub fn start_tray(layout: &Layout, sid: &str) -> Result<(), String> {
    let name = tray_task_name(sid);
    // Made once and then only run: replacing a task can end the copy that is running.
    if schtasks(&["/Query", "/TN", &name], Duration::from_secs(30)).code != 0 {
        let task = tray_task(layout, sid, &system_root(), windows_build());
        create_task(layout, &name, &task)?;
    }
    must(
        &system32("schtasks.exe"),
        &["/Run", "/TN", &name],
        "Starting the tray",
        NORMAL,
    )
    .map(drop)
}

fn icacls(args: &[&str], what: &str, limit: Duration) -> Result<Ran, String> {
    must(&system32("icacls.exe"), args, what, limit)
}

/// Only SYSTEM and administrators, not inherited from ProgramData (where
/// every user may read).
fn lock_data(dir: &str) -> Result<(), String> {
    let system = format!("*{SYSTEM_SID}:(OI)(CI)F");
    let admins = format!("*{ADMINISTRATORS_SID}:(OI)(CI)F");
    icacls(
        &[dir, "/inheritance:r", "/grant:r", &system, &admins, "/Q"],
        "Locking the data folder",
        NORMAL,
    )
    .map(drop)
}

fn revoke(dir: &str, sid: &str) {
    let account = format!("*{sid}");
    let _ = run(
        &system32("icacls.exe"),
        &[dir, "/remove:g", &account, "/Q"],
        None,
        NORMAL,
    );
}

/// The data folder for service mode, as 0.3.0 set it: SYSTEM (the service)
/// and administrators only, nothing inherited. A tray account's access is
/// removed, and what it created is given back to administrators so it
/// cannot re-share it.
fn data_for_service(context: &Context, mode: &ModeFile) -> Result<(), String> {
    let dir = &context.data;
    std::fs::create_dir_all(join(dir, &["logs"]))
        .map_err(|problem| format!("Making the data folder failed: {problem}"))?;
    // Checked before anything changes: the recursive steps below must not
    // follow a link out of the folder.
    let links = find_links(Path::new(dir), 20)
        .map_err(|problem| format!("Reading the data folder failed: {problem}"))?;
    if !links.is_empty() {
        return Err(format!(
            "The data folder holds links or junctions, so its permissions were left as they are. Remove these and try again: {}",
            links.join(", ")
        ));
    }
    lock_data(dir)?;
    if let Some(sid) = &mode.user_sid {
        revoke(dir, sid);
    }
    let admins = format!("*{ADMINISTRATORS_SID}");
    let inside = join(dir, &["*"]);
    let _ = run(
        &system32("icacls.exe"),
        &[dir, "/setowner", &admins, "/T", "/C", "/Q"],
        None,
        LONG,
    );
    // Everything inside goes back to what it inherits, dropping entries anyone added.
    let _ = run(
        &system32("icacls.exe"),
        &[&inside, "/reset", "/T", "/C", "/Q"],
        None,
        LONG,
    );
    Ok(())
}

/// Uninstalling without -Purge: the data stays, the tray account's access does not.
fn revoke_tray_access(data: &str, mode: Option<&ModeFile>) {
    if let Some(sid) = mode.and_then(|mode| mode.user_sid.as_deref())
        && Path::new(data).exists()
    {
        revoke(data, sid);
    }
}

fn data_for_tray(context: &Context, sid: &str) -> Result<(), String> {
    std::fs::create_dir_all(join(&context.data, &["logs"]))
        .map_err(|problem| format!("Making the data folder failed: {problem}"))?;
    lock_data(&context.data)?;
    let grant = format!("*{sid}:(OI)(CI)M");
    icacls(
        &[&context.data, "/grant", &grant, "/Q"],
        "Letting the tray's account use the data folder",
        NORMAL,
    )
    .map(drop)
}

/// The service as WinSW registers it: LocalSystem, as in 0.3.0.
fn register_plain_service(context: &Context) -> Result<(), String> {
    if service_state().installed {
        return Ok(());
    }
    must(
        &context.layout.wrapper,
        &["install"],
        "Registering the service",
        NORMAL,
    )
    .map(drop)
}

/// For the tray, and never fatal: the tray account's start/stop rights and
/// the panel's switch helper.
fn service_extras(context: &Context, mode: &ModeFile) {
    let say = context.say;
    if let Some(sid) = &mode.user_sid {
        let granted = must(
            &system32("sc.exe"),
            &["sdshow", SERVICE_ID],
            "Reading the service's permissions",
            SHORT,
        )
        .and_then(|shown| grant_service_control(&shown.stdout, sid))
        .and_then(|sddl| {
            must(
                &system32("sc.exe"),
                &["sdset", SERVICE_ID, &sddl],
                "Letting the tray's account start and stop the service",
                SHORT,
            )
        });
        if let Err(problem) = granted {
            say(&format!(
                "Warning: {problem}. The tray can show the service's state but its Start and Stop will need administrator rights."
            ));
        }
    }
    if let Err(problem) = create_task(&context.layout, SWITCH_TASK, &switch_task(&context.layout)) {
        say(&format!(
            "Warning: {problem}. Switching to tray mode from the panel will not work; use the command line."
        ));
    }
}

fn unregister_service(context: &Context) -> Result<(), String> {
    if !service_state().installed {
        return Ok(());
    }
    stop_service()?;
    must(
        &context.layout.wrapper,
        &["uninstall"],
        "Removing the service",
        NORMAL,
    )
    .map(drop)
}

/// Service mode. From tray mode the tray is told first (it stops its server
/// when run-mode.json changes); on failure everything goes back to tray mode.
pub fn apply_service(
    context: &Context,
    mode: &ModeFile,
    previous: Option<Mode>,
) -> Result<(), String> {
    let say = context.say;
    let next = ModeFile {
        mode: Mode::Service,
        ..mode.clone()
    };
    write_mode_file(&context.layout, &next)?;
    let attempt = || -> Result<(), String> {
        if previous == Some(Mode::Tray) {
            say("Waiting for the tray to stop its server…");
            if !server_down(context, Duration::from_secs(40)) {
                return Err("The tray's server is still running after 40 seconds.".into());
            }
        }
        say("Registering the service…");
        register_plain_service(context)?;
        service_extras(context, &next);
        data_for_service(context, &next)?;
        say("Starting the service…");
        start_service()?;
        if !server_up(context, Duration::from_secs(90)) {
            return Err(format!(
                "The service started but the server is not answering on port {}. See {}.",
                context.client_port,
                join(&context.data, &["logs"])
            ));
        }
        Ok(())
    };
    if let Err(problem) = attempt() {
        let Some(sid) = mode
            .user_sid
            .as_deref()
            .filter(|_| previous == Some(Mode::Tray))
        else {
            // A new install or an upgrade: leave at least a plain service running.
            say("That failed; making sure the service is registered and started.");
            let _ = register_plain_service(context);
            let _ = start_service();
            return Err(problem);
        };
        say("That failed; going back to tray mode.");
        let _ = unregister_service(context);
        let _ = data_for_tray(context, sid);
        let _ = write_mode_file(
            &context.layout,
            &ModeFile {
                mode: Mode::Tray,
                ..mode.clone()
            },
        );
        return Err(format!("{problem} The server is back in tray mode."));
    }
    say("The server runs as a Windows service.");
    Ok(())
}

/// Tray mode. The service is stopped, the tray takes over, and only once its
/// server answers is the service removed; on failure the service starts again.
pub fn apply_tray(
    context: &Context,
    mode: &ModeFile,
    previous: Option<Mode>,
    require_signed_in: bool,
) -> Result<(), String> {
    let say = context.say;
    let Some(sid) = mode.user_sid.as_deref() else {
        return Err("Tray mode needs the Windows account to run for: add --user <account>.".into());
    };
    let who = mode.user_name.as_deref().unwrap_or(sid);
    let signed_in = is_signed_in(sid);
    if require_signed_in && !signed_in {
        return Err(format!(
            "{who} is not signed in to Windows, and tray mode runs the server on their desktop. Sign in as {who} and try again."
        ));
    }
    let service = service_state();
    let was_running = service.installed && ["running", "starting"].contains(&service.state);
    let attempt = || -> Result<(), String> {
        data_for_tray(context, sid)?;
        if service.installed {
            say("Stopping the service…");
            stop_service()?;
            server_down(context, Duration::from_secs(15));
        }
        write_mode_file(
            &context.layout,
            &ModeFile {
                mode: Mode::Tray,
                ..mode.clone()
            },
        )?;
        if signed_in {
            say(&format!("Starting the tray for {who}…"));
            start_tray(&context.layout, sid)?;
            if !server_up(context, Duration::from_secs(90)) {
                return Err(format!(
                    "The tray started but the server is not answering on port {}. See {}.",
                    context.client_port,
                    join(&context.data, &["logs", "server.log"])
                ));
            }
        }
        unregister_service(context)
    };
    if let Err(problem) = attempt() {
        if previous != Some(Mode::Service) || !service.installed {
            return Err(problem);
        }
        say("That failed; going back to service mode.");
        let _ = write_mode_file(
            &context.layout,
            &ModeFile {
                mode: Mode::Service,
                ..mode.clone()
            },
        );
        server_down(context, Duration::from_secs(30));
        let _ = data_for_service(context, mode);
        if was_running {
            let _ = start_service();
        }
        return Err(format!(
            "{problem} The server is back to running as a service."
        ));
    }
    say(&match signed_in {
        true => format!("The server runs from {who}'s tray."),
        false => format!("The server will start from the tray when {who} signs in."),
    });
    Ok(())
}

/// Removes the service and the tasks; uninstall.ps1 does the rest.
fn remove_all(context: &Context) -> Result<(), String> {
    unregister_service(context)?;
    let listed = schtasks(&["/Query", "/FO", "CSV", "/NH"], NORMAL);
    for name in our_tasks(&listed.stdout) {
        schtasks(&["/Delete", "/TN", &name, "/F"], NORMAL);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// For the panel (inside the running server)

fn uninstalled(running: &str) -> Value {
    json!({"platform": "windows", "running": running, "packaged": false, "mode": null, "user": null,
        "service": UNKNOWN.json(), "switchTo": null, "boot": null, "lastSwitch": null})
}

/// What the panel shows of how the server is run.
pub fn info() -> Value {
    let running = running();
    let Some(layout) = installed() else {
        return uninstalled(running);
    };
    let mode = read_mode_file(&layout);
    let service = service_state();
    let switch_to = match running {
        "service" => Some(
            match mode.as_ref().and_then(|mode| mode.user_sid.as_ref()) {
                Some(_) => json!({"mode": "tray", "available": true, "reason": "",
                "command": elevated_command(Some(&layout), "service mode tray")}),
                None => json!({"mode": "tray", "available": false,
                "reason": "No Windows account is set up for the tray. Run this in an elevated PowerShell, with the account that signs in to this machine:",
                "command": elevated_command(Some(&layout), "service mode tray --user <account>")}),
            },
        ),
        "tray" => Some(json!({"mode": "service", "available": false,
            "reason": "Installing a Windows service needs administrator rights, which the tray does not have. Choose Run as a Windows service in the tray icon's menu, or run this in an elevated PowerShell:",
            "command": elevated_command(Some(&layout), "service mode service")})),
        _ => None,
    };
    let user = mode
        .as_ref()
        .and_then(|mode| mode.user_name.clone().or_else(|| mode.user_sid.clone()));
    json!({"platform": "windows", "running": running, "packaged": true,
        "mode": mode.as_ref().map(|mode| mode.mode), "user": user, "service": service.json(),
        "switchTo": switch_to, "boot": null, "lastSwitch": read_switch(&layout)})
}

/// Asks the elevated helper to switch to tray mode. The server keeps running
/// until the helper stops it. The error is the status and the message.
pub fn request_mode_switch(target: &str, client_port: u16) -> Result<Mode, (u16, String)> {
    let Some(target) = Mode::parse(target) else {
        return Err((400, "Unknown mode.".into()));
    };
    let info = info();
    let offered = &info["switchTo"];
    if offered["mode"] != target.name() {
        return Err((
            409,
            match info["mode"] == target.name() {
                true => format!("The server already runs in {} mode.", target.name()),
                false => "This server cannot switch to that mode from here.".into(),
            },
        ));
    }
    let command = offered["command"].as_str().unwrap_or_default();
    if offered["available"] != true {
        let reason = offered["reason"].as_str().unwrap_or_default();
        return Err((409, format!("{reason} {command}")));
    }
    let Some(layout) = installed() else {
        return Err((
            409,
            "This server was not installed from the package.".into(),
        ));
    };
    let last = read_switch(&layout);
    let busy = |last: &Switch| {
        ["requested", "working"].contains(&last.state) && now() - last.at < REQUEST_TTL_MS
    };
    if last.as_ref().is_some_and(busy) {
        return Err((409, "A switch is already under way.".into()));
    }
    let request = Switch {
        state: "requested",
        target,
        message: String::new(),
        at: now(),
        client_port: Some(client_port),
    };
    write_switch(&layout, &request)
        .map_err(|problem| (500, format!("The switch could not be asked for: {problem}")))?;
    let ran = schtasks(&["/Run", "/TN", SWITCH_TASK], Duration::from_secs(30));
    if ran.code != 0 {
        let failed = Switch {
            state: "failed",
            message: "Windows would not start the switch helper.".into(),
            at: now(),
            client_port: None,
            ..request
        };
        let _ = write_switch(&layout, &failed);
        return Err((
            500,
            format!(
                "Windows would not start the switch helper ({}). The server keeps running as it is. To switch, run this in an elevated PowerShell: {command}",
                ran.tail(2)
            ),
        ));
    }
    Ok(target)
}

// ---------------------------------------------------------------------------
// The command line: invid-voice service <action>

pub struct Options<'a> {
    pub data: &'a Path,
    pub json: bool,
    pub mode: Option<&'a str>,
    pub user: Option<&'a str>,
}

fn fail(message: &str) -> u8 {
    eprintln!("{message}");
    2
}

fn need_elevation() -> bool {
    if is_elevated() {
        return true;
    }
    eprintln!(
        "This needs administrator rights. Run it in an elevated PowerShell (Run as administrator)."
    );
    false
}

/// The app port, read without changing anything; the default when there is
/// no database yet.
fn client_port(data: &Path) -> u16 {
    use rusqlite::{Connection, OpenFlags};
    let path = data.join("voice.db");
    if !path.is_file() {
        return 9987;
    }
    let read = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).and_then(|db| {
        db.query_row(
            "SELECT value FROM settings WHERE key='clientPort'",
            [],
            |row| row.get::<_, String>(0),
        )
    });
    read.ok().and_then(|port| port.parse().ok()).unwrap_or(9987)
}

/// `invid-voice service <action>` on Windows. Returns the exit code.
pub fn command(args: &[String], options: &Options) -> u8 {
    let action = args.first().map_or("status", String::as_str);
    let Some(layout) = installed() else {
        if action == "status" {
            match options.json {
                true => println!("{:#}", json!({"platform": "windows", "packaged": false})),
                false => println!(
                    "Not installed from a package: there is no service; run the server by hand."
                ),
            }
            return 0;
        }
        return fail(
            "This copy was not installed from the Windows package, so there is no service to manage.",
        );
    };
    let Some(data) = options.data.to_str() else {
        return fail("The data folder's name is not one this program can pass on.");
    };
    let mode = read_mode_file(&layout).unwrap_or(ModeFile {
        mode: Mode::Service,
        user_sid: None,
        user_name: None,
    });

    match action {
        "status" => {
            let present = read_mode_file(&layout);
            let service = service_state();
            let last = read_switch(&layout);
            if options.json {
                println!(
                    "{:#}",
                    json!({"platform": "windows", "packaged": true,
                        "mode": present.as_ref().map(|mode| mode.mode),
                        "user": present.as_ref().and_then(|mode| mode.user_name.clone()),
                        "userSid": present.as_ref().and_then(|mode| mode.user_sid.clone()),
                        "service": service.json(), "lastSwitch": last})
                );
                return 0;
            }
            match &present {
                Some(mode) => println!("Mode:     {}", mode.mode.name()),
                None => println!("Mode:     service (no run-mode.json)"),
            }
            if let Some(sid) = present.as_ref().and_then(|mode| mode.user_sid.as_deref()) {
                let name = present.as_ref().and_then(|mode| mode.user_name.as_deref());
                match name {
                    Some(name) => println!("Account:  {name} {sid}"),
                    None => println!("Account:  {sid}"),
                }
            }
            println!("Service:  {}", service.describe());
            if let Some(last) = last {
                let message = match last.message.is_empty() {
                    true => String::new(),
                    false => format!(" ({})", last.message),
                };
                println!(
                    "Last switch to {}: {}{message}, {}",
                    last.target.name(),
                    last.state,
                    crate::log::stamp(last.at.max(0) as u64)
                );
            }
            0
        }
        "start" | "stop" | "restart" => {
            if mode.mode == Mode::Tray {
                return fail(
                    "In tray mode the tray icon runs the server: use its menu (Start, Stop, Restart).",
                );
            }
            let refused = "Windows refused: this account may not control the service. Run it as administrator.";
            if action != "start" {
                let stop = sc(&["stop", SERVICE_ID], Duration::from_secs(30));
                match stop.code {
                    5 => return fail(refused),
                    0 | 1062 => {}
                    _ => return fail(&stop.tail(3)),
                }
                let stopped = wait_for(
                    || service_state().state == "stopped",
                    Duration::from_secs(45),
                    Duration::from_secs(1),
                );
                if !stopped {
                    return fail("The service did not stop within 45 seconds.");
                }
                if action == "stop" {
                    return 0;
                }
            }
            let start = sc(&["start", SERVICE_ID], Duration::from_secs(30));
            match start.code {
                5 => fail(refused),
                0 | 1056 => 0,
                _ => fail(&start.tail(3)),
            }
        }
        "enable" | "disable" => {
            if mode.mode == Mode::Tray {
                return fail(
                    "In tray mode the server starts when its account signs in; use \"Start when I sign in\" in the tray menu.",
                );
            }
            if !need_elevation() {
                return 2;
            }
            let start = if action == "enable" {
                "delayed-auto"
            } else {
                "demand"
            };
            match must(
                &system32("sc.exe"),
                &["config", SERVICE_ID, "start=", start],
                "Changing the start type",
                SHORT,
            ) {
                Ok(_) => 0,
                Err(problem) => {
                    eprintln!("{problem}");
                    1
                }
            }
        }
        "mode" | "install" => {
            let target = match action {
                "mode" => args.get(1).map(String::as_str),
                _ => options.mode,
            };
            let Some(target) = target.and_then(Mode::parse) else {
                return fail(match action {
                    "mode" => "Usage: invid-voice service mode <service|tray> [--user <account>]",
                    _ => {
                        "Usage: invid-voice service install --mode <service|tray> [--user <account>]"
                    }
                });
            };
            if !need_elevation() {
                return 2;
            }
            let mut next = mode.clone();
            if let Some(user) = options.user {
                match resolve_account(user) {
                    Ok((sid, name)) => {
                        next.user_sid = Some(sid);
                        next.user_name = Some(name);
                    }
                    Err(problem) => return fail(&problem),
                }
            }
            let say = |line: &str| println!("{line}");
            let context = Context {
                layout: layout.clone(),
                data: data.to_owned(),
                client_port: client_port(options.data),
                say: &say,
            };
            // Installing: the installer has already stopped whatever ran before.
            let previous = match action {
                "mode" => read_mode_file(&layout)
                    .map(|mode| mode.mode)
                    .or_else(|| service_state().installed.then_some(Mode::Service)),
                _ => None,
            };
            let applied = match target {
                Mode::Service => apply_service(&context, &next, previous),
                Mode::Tray => apply_tray(&context, &next, previous, false),
            };
            if let Err(problem) = applied {
                return fail(&problem);
            }
            // Updates, in every mode. Made once and then left: replacing a
            // task ends the copy that is running, and the update task runs
            // this installer.
            if schtasks(&["/Query", "/TN", UPDATE_TASK], Duration::from_secs(30)).code != 0
                && let Err(problem) =
                    create_task(&layout, UPDATE_TASK, &update_task(&layout, &system_root()))
            {
                println!(
                    "Warning: {problem}. The server will not update itself; install new versions by hand."
                );
            }
            // The tray watches (service mode) or runs (tray mode) the server for its account.
            if let Some(sid) = next.user_sid.as_deref()
                && target == Mode::Service
                && is_signed_in(sid)
            {
                let _ = start_tray(&layout, sid);
            }
            0
        }
        "run-switch" => {
            // The SYSTEM task the panel starts. It acts only on a fresh,
            // well-formed request.
            let request = read_switch(&layout);
            let Some(target) = pending_request(request.as_ref(), now()) else {
                return 0;
            };
            let report = |state: &'static str, message: String| {
                let switch = Switch {
                    state,
                    target,
                    message,
                    at: now(),
                    client_port: None,
                };
                let _ = write_switch(&layout, &switch);
            };
            report("working", String::new());
            let lines = RefCell::new(Vec::<String>::new());
            let say = |line: &str| lines.borrow_mut().push(line.to_owned());
            let context = Context {
                layout: layout.clone(),
                data: data.to_owned(),
                client_port: request
                    .and_then(|request| request.client_port)
                    .unwrap_or(9987),
                say: &say,
            };
            let switched = match target {
                Mode::Tray => apply_tray(&context, &mode, Some(Mode::Service), true),
                Mode::Service => {
                    Err("Only a switch to tray mode can be asked for from the panel.".into())
                }
            };
            match switched {
                Ok(()) => {
                    let last = lines.borrow().last().cloned().unwrap_or_default();
                    report("done", last);
                    0
                }
                Err(problem) => {
                    let message = match problem.contains("back to running as a service") {
                        true => problem,
                        false => format!("{problem} The server keeps running as a service."),
                    };
                    report("failed", message);
                    1
                }
            }
        }
        "uninstall" => {
            if !need_elevation() {
                return 2;
            }
            let say = |line: &str| println!("{line}");
            let context = Context {
                layout: layout.clone(),
                data: data.to_owned(),
                client_port: 0,
                say: &say,
            };
            if let Err(problem) = remove_all(&context) {
                return fail(&problem);
            }
            // The data stays (uninstall.ps1 -Purge deletes it); the tray
            // account's access to it does not.
            revoke_tray_access(data, read_mode_file(&layout).as_ref());
            println!("The service and its scheduled tasks are removed.");
            0
        }
        other => fail(&format!(
            "Unknown service command: {other}. Run invid-voice --help."
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sids_and_the_mode_file() {
        assert!(is_sid("S-1-5-18"));
        assert!(is_sid("S-1-5-21-1004336348-1177238915-682003330-1001"));
        assert!(!is_sid("S-1-5"));
        assert!(!is_sid("S-1-5-"));
        assert!(!is_sid("S-1-5-x"));
        assert!(!is_sid("s-1-5-18"));
        assert!(!is_sid("S-1-5-18\" & calc"));
        let text = format_mode_file(&ModeFile {
            mode: Mode::Tray,
            user_sid: Some("S-1-5-21-1-2-3-1001".into()),
            user_name: Some("HOST\\ana".into()),
        });
        assert_eq!(
            text,
            "{\n  \"mode\": \"tray\",\n  \"userSid\": \"S-1-5-21-1-2-3-1001\",\n  \"userName\": \"HOST\\\\ana\"\n}\r\n"
        );
        let read = parse_mode_file(&text).unwrap();
        assert_eq!(read.mode, Mode::Tray);
        assert_eq!(read.user_sid.as_deref(), Some("S-1-5-21-1-2-3-1001"));
        assert_eq!(read.user_name.as_deref(), Some("HOST\\ana"));
        // As 1.0.0 wrote it, and with a byte order mark.
        let old = "\u{feff}{\r\n  \"mode\": \"service\",\r\n  \"userSid\": null,\r\n  \"userName\": null\r\n}\r\n";
        assert_eq!(
            parse_mode_file(old),
            Some(ModeFile {
                mode: Mode::Service,
                user_sid: None,
                user_name: None
            })
        );
        // A bad account is dropped, a bad mode refuses the file.
        let odd = parse_mode_file(r#"{"mode":"service","userSid":"nobody","userName":7}"#).unwrap();
        assert_eq!((odd.user_sid, odd.user_name), (None, None));
        assert_eq!(parse_mode_file(r#"{"mode":"daemon"}"#), None);
        assert_eq!(parse_mode_file("not json"), None);
        let long = format!(r#"{{"mode":"tray","userName":"{}"}}"#, "a".repeat(257));
        assert_eq!(parse_mode_file(&long).unwrap().user_name, None);
    }

    #[test]
    fn switch_requests_expire_and_are_read_strictly() {
        let switch = parse_switch(
            r#"{"state":"requested","target":"tray","message":"","at":1000000,"clientPort":9987}"#,
        )
        .unwrap();
        assert_eq!(switch.client_port, Some(9987));
        assert_eq!(pending_request(Some(&switch), 1_000_000), Some(Mode::Tray));
        assert_eq!(
            pending_request(Some(&switch), 1_000_000 + REQUEST_TTL_MS),
            Some(Mode::Tray)
        );
        assert_eq!(
            pending_request(Some(&switch), 1_000_001 + REQUEST_TTL_MS),
            None
        );
        assert_eq!(pending_request(Some(&switch), 1_000_000 - 60_001), None);
        let working = Switch {
            state: "working",
            ..switch.clone()
        };
        assert_eq!(pending_request(Some(&working), 1_000_000), None);
        assert_eq!(pending_request(None, 0), None);
        // What is written is what the tray and the panel read.
        let written = serde_json::to_string(&switch).unwrap();
        assert_eq!(
            written,
            r#"{"state":"requested","target":"tray","message":"","at":1000000,"clientPort":9987}"#
        );
        assert_eq!(parse_switch(&written), Some(switch));
        let done = Switch {
            state: "done",
            target: Mode::Service,
            message: "ok".into(),
            at: 5,
            client_port: None,
        };
        assert_eq!(
            serde_json::to_string(&done).unwrap(),
            r#"{"state":"done","target":"service","message":"ok","at":5}"#
        );
        for bad in [
            r#"{"state":"later","target":"tray","at":1}"#,
            r#"{"state":"done","target":"daemon","at":1}"#,
            r#"{"state":"done","target":"tray"}"#,
            r#"{"state":"done","target":"tray","at":"soon"}"#,
        ] {
            assert_eq!(parse_switch(bad), None, "{bad}");
        }
        let port = parse_switch(r#"{"state":"done","target":"tray","at":1,"clientPort":70000}"#);
        assert_eq!(port.unwrap().client_port, None);
        let long = format!(
            r#"{{"state":"failed","target":"tray","at":1,"message":"{}"}}"#,
            "x".repeat(1200)
        );
        assert_eq!(parse_switch(&long).unwrap().message.len(), 1000);
    }

    #[test]
    fn sc_output_becomes_a_state() {
        let running = "\r\nSERVICE_NAME: InvidVoiceServer \r\n        TYPE               : 10  WIN32_OWN_PROCESS  \r\n        STATE              : 4  RUNNING \r\n                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)\r\n        WIN32_EXIT_CODE    : 0  (0x0)\r\n";
        assert_eq!(
            parse_sc_query(running, 0),
            State {
                installed: true,
                state: "running",
                start_at_boot: None
            }
        );
        let state = |n: u32| parse_sc_query(&format!("        STATE   : {n}  X"), 0).state;
        assert_eq!(
            [1, 2, 3, 4, 5, 6, 7, 9].map(state),
            [
                "stopped", "starting", "stopping", "running", "starting", "stopping", "paused",
                "unknown"
            ]
        );
        let missing = "[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\r\n\r\nThe specified service does not exist as an installed service.\r\n";
        assert!(!parse_sc_query(missing, 1060).installed);
        assert!(!parse_sc_query(missing, 1).installed);
        // 1060 only as a number of its own.
        assert_eq!(parse_sc_query("code 10601", 1).state, "unknown");
        assert!(!parse_sc_query("code 10601", 1).installed);
        assert!(parse_sc_query("", 0).installed);
        let config = "[SC] QueryServiceConfig SUCCESS\r\n\r\nSERVICE_NAME: InvidVoiceServer\r\n        TYPE               : 10  WIN32_OWN_PROCESS\r\n        START_TYPE         : 2   AUTO_START  (DELAYED)\r\n";
        assert_eq!(parse_sc_start_type(config), Some(true));
        assert_eq!(
            parse_sc_start_type("        START_TYPE         : 3   DEMAND_START"),
            Some(false)
        );
        assert_eq!(
            parse_sc_start_type("        START_TYPE         : 4   DISABLED"),
            Some(false)
        );
        assert_eq!(parse_sc_start_type("nothing"), None);
    }

    #[test]
    fn elevation_service_rights_tasks_and_builds() {
        let admin = "\"Mandatory Label\\High Mandatory Level\",\"Label\",\"S-1-16-12288\",\"\"\r\n";
        let system = "\"Mandatory Label\\System Mandatory Level\",\"Label\",\"S-1-16-16384\",\"\"";
        let user = "\"Mandatory Label\\Medium Mandatory Level\",\"Label\",\"S-1-16-8192\",\"\"";
        assert!(elevated_from_whoami(admin) && elevated_from_whoami(system));
        assert!(!elevated_from_whoami(user));

        let shown = "\r\nD:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)\r\n";
        let granted = grant_service_control(shown, "S-1-5-21-1-2-3-1001").unwrap();
        assert_eq!(
            granted,
            "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPWPLORC;;;S-1-5-21-1-2-3-1001)"
        );
        // Added once, and only for a SID.
        assert_eq!(
            grant_service_control(&granted, "S-1-5-21-1-2-3-1001").unwrap(),
            granted
        );
        assert!(grant_service_control(shown, "S-1-5-21-1-2-3-1001)(A;;GA;;;WD").is_err());
        assert!(grant_service_control("O:SY", "S-1-5-18").is_err());

        let csv = "\"\\Invid Voice Server\\Switch mode\",\"N/A\",\"Ready\"\r\n\"\\Invid Voice Server\\Update\",\"12/15/2026 6:00:00 PM\",\"Ready\"\r\n\"\\Invid Voice Server\\Update\",\"N/A\",\"Ready\"\r\n\"\\Microsoft\\Windows\\Defrag\\ScheduledDefrag\",\"N/A\",\"Ready\"\r\n\"\\Invid Voice Server Other\\x\",\"N/A\",\"Ready\"\r\n";
        assert_eq!(
            our_tasks(csv),
            [
                "\\Invid Voice Server\\Switch mode",
                "\\Invid Voice Server\\Update"
            ]
        );

        let reg = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\r\n    CurrentBuildNumber    REG_SZ    20348\r\n\r\n";
        assert_eq!(parse_build(reg), Some(20348));
        assert_eq!(parse_build("ERROR: The system was unable to find"), None);
    }

    #[test]
    fn layout_and_task_definitions() {
        let layout = layout("C:\\Program Files\\Invid Voice Server\\");
        assert_eq!(layout.prefix, "C:\\Program Files\\Invid Voice Server");
        assert_eq!(
            layout.program,
            "C:\\Program Files\\Invid Voice Server\\invid-voice.exe"
        );
        assert_eq!(
            layout.switch_file,
            "C:\\Program Files\\Invid Voice Server\\state\\switch.json"
        );
        assert_eq!(
            layout.update_status,
            "C:\\Program Files\\Invid Voice Server\\state\\update.json"
        );
        assert_eq!(
            layout.panel_file,
            "C:\\Program Files\\Invid Voice Server\\state\\panel.json"
        );
        assert_eq!(
            layout.tray_script,
            "C:\\Program Files\\Invid Voice Server\\tray\\tray.ps1"
        );
        assert_eq!(
            elevated_command(Some(&layout), "service mode tray"),
            "& \"C:\\Program Files\\Invid Voice Server\\invid-voice.exe\" service mode tray"
        );

        let (command, arguments) = tray_launch(&layout, "C:\\Windows", 20348);
        assert_eq!(command, "C:\\Windows\\System32\\conhost.exe");
        assert_eq!(
            arguments,
            "--headless \"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -STA -File \"C:\\Program Files\\Invid Voice Server\\tray\\tray.ps1\""
        );
        let (command, _) = tray_launch(&layout, "C:\\Windows", 0);
        assert_eq!(
            command,
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        );

        let update = task_xml(&update_task(&layout, "C:\\Windows")).unwrap();
        assert!(update.starts_with("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"));
        assert!(update.contains("<UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel>"));
        assert!(update.contains("<BootTrigger><Delay>PT15M</Delay></BootTrigger>"));
        assert!(update.contains("<Interval>PT6H</Interval>"));
        assert!(update.contains("<StartWhenAvailable>true</StartWhenAvailable>"));
        assert!(update.contains("<ExecutionTimeLimit>PT1H</ExecutionTimeLimit>"));
        assert!(update.contains("<Arguments>-NoProfile -NonInteractive -ExecutionPolicy Bypass -File &#34;C:\\Program Files\\Invid Voice Server\\update.ps1&#34;</Arguments>"));
        assert!(update.contains("<WorkingDirectory>C:\\Windows\\System32</WorkingDirectory>"));
        assert!(
            update.contains("<SecurityDescriptor>D:P(A;;FA;;;SY)(A;;FA;;;BA)</SecurityDescriptor>")
        );

        let switch = task_xml(&switch_task(&layout)).unwrap();
        assert!(!switch.contains("<Triggers>"));
        assert!(switch.contains("<Command>C:\\Program Files\\Invid Voice Server\\invid-voice.exe</Command><Arguments>service run-switch</Arguments>"));
        assert!(switch.contains("<ExecutionTimeLimit>PT15M</ExecutionTimeLimit>"));

        let sid = "S-1-5-21-1-2-3-1001";
        assert_eq!(
            tray_task_name(sid),
            "\\Invid Voice Server\\Tray S-1-5-21-1-2-3-1001"
        );
        let tray = task_xml(&tray_task(&layout, sid, "C:\\Windows", 26100)).unwrap();
        assert!(tray.contains("<UserId>S-1-5-21-1-2-3-1001</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel>"));
        assert!(tray.contains("<Command>C:\\Windows\\System32\\conhost.exe</Command>"));
        assert!(tray.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(task_xml(&tray_task(&layout, "<x>", "C:\\Windows", 26100)).is_err());

        // Text in a definition cannot end its element.
        assert_eq!(xml("a<b>&\"c'"), "a&#60;b&#62;&#38;&#34;c&#39;");
        let bytes = utf16("<T é>");
        assert_eq!(&bytes[..4], &[0xff, 0xfe, b'<', 0]);
        assert_eq!(bytes.len(), 2 + 2 * 5);
        // PowerShell's -EncodedCommand.
        assert_eq!(encoded_command("1+1"), "MQArADEA");
    }

    #[test]
    fn links_inside_the_data_folder_are_found() {
        let dir =
            std::env::temp_dir().join(format!("invid-windows-{}", crate::store::token(8).unwrap()));
        std::fs::create_dir_all(dir.join("tls")).unwrap();
        std::fs::write(dir.join("tls/a.crt"), "x").unwrap();
        assert!(find_links(&dir, 20).unwrap().is_empty());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc", dir.join("tls/out")).unwrap();
            assert_eq!(find_links(&dir, 20).unwrap().len(), 1);
            assert_eq!(find_links(&dir.join("tls/out"), 20).unwrap().len(), 1);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn output_tails_and_the_client_port() {
        let ran = Ran {
            code: 1,
            stdout: "one\ntwo\nthree\n".into(),
            stderr: "  ".into(),
        };
        assert_eq!(ran.tail(2), "two three");
        let dir =
            std::env::temp_dir().join(format!("invid-windows-{}", crate::store::token(8).unwrap()));
        std::fs::create_dir_all(&dir).unwrap();
        // No database yet: the default, and none is made.
        assert_eq!(client_port(&dir), 9987);
        assert!(!dir.join("voice.db").exists());
        let db = crate::store::open(&dir.join("voice.db")).unwrap();
        crate::store::set(&db, "clientPort", "9443").unwrap();
        drop(db);
        assert_eq!(client_port(&dir), 9443);
        std::fs::remove_dir_all(dir).unwrap();
        // Off Windows nothing is installed and nothing is run.
        if !cfg!(windows) {
            assert!(installed().is_none());
            assert_eq!(service_state(), UNKNOWN);
            assert_eq!(info()["packaged"], false);
        }
    }
}
