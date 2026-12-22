//! Signed updates, published to https://updates.invid.au/voice-server/.
//!
//! Nothing here runs inside the server with privileges. The privileged side
//! is `invid-voice update run`, started as root by a systemd timer (Linux) or
//! as SYSTEM by a scheduled task through update.ps1 (Windows), every six
//! hours and shortly after boot, and when the panel asks. It reads the signed
//! feed, and when a newer version is due downloads it, checks it against the
//! feed and unpacks it. On Linux it then runs the package's own installer,
//! which stops the server, swaps the program files and starts it again
//! (putting the previous version back if the new one does not start). On
//! Windows it prints `ready <folder>` and `target <version>` for update.ps1,
//! which runs the package's install.ps1 from outside the program folder and
//! reports with `update finish`, as 1.0.0 did. The server only shows the
//! status and passes on the operator's requests.
use crate::{
    fetch,
    update::{self, Offer, Package, Platform},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

type Failure = Box<dyn std::error::Error + Send + Sync>;

const FEED: &str = "stable-v1.json";
/// How long a failed version is left alone before the timer tries it again.
const RETRY_FAILED_MS: i64 = 24 * 3_600_000;
/// An operator's Install now or Check now counts for this long.
const REQUEST_TTL_MS: i64 = 30 * 60_000;
/// Where the Linux package installs the program.
const PREFIX: &str = "/opt/invid-voice";

fn now() -> i64 {
    crate::certificate::now()
}

/// A setting only a build for testing reads: a release build ignores it, so
/// an installed server cannot be pointed at another feed, key or folder.
fn seam(name: &str) -> Option<String> {
    cfg!(debug_assertions)
        .then(|| std::env::var(name).ok().filter(|value| !value.is_empty()))
        .flatten()
}

fn origin() -> String {
    seam("INVID_VOICE_UPDATE_ORIGIN").unwrap_or_else(|| update::ORIGIN.to_owned())
}

fn prefix() -> PathBuf {
    seam("INVID_VOICE_PREFIX").map_or_else(|| PREFIX.into(), PathBuf::from)
}

/// The version that is running: the package's own record of it, or the build's.
pub fn current_version() -> String {
    let beside = std::env::current_exe()
        .ok()
        .and_then(|program| std::fs::read_to_string(program.with_file_name("VERSION")).ok());
    let packaged = beside
        .map(|text| text.trim().to_owned())
        .filter(|text| update::version(text).is_ok());
    // A development build is the version it will be released as.
    packaged.unwrap_or_else(|| {
        crate::runtime::VERSION
            .split('-')
            .next()
            .unwrap_or("")
            .to_owned()
    })
}

pub fn platform() -> Option<Platform> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Some(Platform::LinuxX64),
        ("windows", "x86_64") => Some(Platform::WindowsX64),
        _ => None,
    }
}

/// Written by the privileged side; read by the server and the panel.
#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub state: String,
    /// The version that was running when this was written.
    pub current: String,
    /// The newest version the feed offered at the last check.
    pub latest: Option<String>,
    /// The version being, or last, installed.
    pub target: Option<String>,
    pub message: String,
    pub checked_at: Option<i64>,
    pub at: i64,
}

/// Written by the server for the privileged side.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
pub struct Asked {
    /// Install updates as soon as they are found (the panel's setting).
    pub auto: bool,
    /// When an operator asked to check now, or 0.
    pub check: i64,
    /// When an operator asked to install now, or 0.
    pub install: i64,
}

pub struct Paths {
    /// The privileged side's status: readable by everyone who may see the server's state.
    pub status: PathBuf,
    /// The server's requests, in the data folder it may write to.
    pub request: PathBuf,
    /// Windows: an administrators-only folder for the download, beside the
    /// program folder.
    pub staging: Option<PathBuf>,
}

pub fn paths(data: &Path) -> Paths {
    match crate::windows::installed() {
        Some(layout) => windows_paths(data, &layout),
        None => Paths {
            status: data.join("update-status.json"),
            request: data.join("update-request.json"),
            staging: None,
        },
    }
}

/// As the 1.0.0 updater placed them: the status in the program's state
/// folder, which only administrators can change.
fn windows_paths(data: &Path, layout: &crate::windows::Layout) -> Paths {
    Paths {
        status: layout.update_status.clone().into(),
        request: data.join("update-request.json"),
        staging: Some(format!("{}.update", layout.prefix).into()),
    }
}

pub fn parse_status(text: &str) -> Option<Status> {
    let data: Value = serde_json::from_str(text).ok()?;
    let state = data["state"].as_str()?;
    let known = [
        "checking",
        "current",
        "available",
        "downloading",
        "installing",
        "done",
        "failed",
    ];
    let at = data["at"].as_f64()? as i64;
    let version = |value: &Value| {
        value
            .as_str()
            .filter(|text| update::version(text).is_ok())
            .map(str::to_owned)
    };
    let message: String = data["message"]
        .as_str()
        .unwrap_or("")
        .chars()
        .take(2000)
        .collect();
    known.contains(&state).then(|| Status {
        state: state.to_owned(),
        current: version(&data["current"]).unwrap_or_default(),
        latest: version(&data["latest"]),
        target: version(&data["target"]),
        message,
        checked_at: data["checkedAt"].as_f64().map(|at| at as i64),
        at,
    })
}

pub fn read_status(paths: &Paths) -> Option<Status> {
    parse_status(&std::fs::read_to_string(&paths.status).ok()?)
}

/// Written whole and renamed into place, so a reader never sees half of it.
pub fn write_status(paths: &Paths, status: &Status) -> std::io::Result<()> {
    if let Some(dir) = paths.status.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let temporary = paths
        .status
        .with_extension(format!("{}.tmp", std::process::id()));
    std::fs::write(&temporary, format!("{}\n", serde_json::to_string(status)?))?;
    std::fs::rename(temporary, &paths.status)
}

pub fn read_request(paths: &Paths) -> Asked {
    let data: Value = (std::fs::read_to_string(&paths.request).ok())
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or(Value::Null);
    let time = |value: &Value| {
        value
            .as_f64()
            .filter(|at| at.is_finite() && *at > 0.0)
            .map_or(0, |at| at as i64)
    };
    Asked {
        auto: data["auto"] != false,
        check: time(&data["check"]),
        install: time(&data["install"]),
    }
}

/// Changes the request, writing only when something changed: every write
/// starts the privileged side (the path unit watches the file). Written in
/// place, not renamed, which is what the path unit sees.
pub fn write_request(paths: &Paths, change: impl FnOnce(&mut Asked)) -> std::io::Result<bool> {
    let before = read_request(paths);
    let mut next = before;
    change(&mut next);
    if paths.request.exists() && next == before {
        return Ok(false);
    }
    std::fs::write(
        &paths.request,
        format!("{}\n", serde_json::to_string(&next)?),
    )?;
    Ok(true)
}

#[derive(Debug, PartialEq)]
pub(crate) enum Decision {
    Current,
    Available(String),
    Held(String),
    Install(String, Package),
}

/// What the privileged side does with an offer. A newer version installs
/// when updates are automatic or an operator asked, unless the same version
/// failed within a day and nobody asked since.
pub(crate) fn decide(
    offer: &Offer,
    current: &str,
    platform: Platform,
    request: Asked,
    previous: Option<&Status>,
    now: i64,
    force: bool,
) -> Result<Decision, String> {
    let from = update::version(current).map_err(|_| format!("Not an X.Y.Z version: {current}"))?;
    let to = update::version(&offer.version)
        .map_err(|_| "The update feed names no valid version.".to_owned())?;
    if !update::path_allowed(from, to) {
        return Err(match to < [1, 1, 0] {
            true => "Unsupported bridge version.".into(),
            false => {
                "Install Invid Voice Server 1.0.0 before upgrading to the native server.".into()
            }
        });
    }
    let Some(offered) = offer.package(platform).filter(|_| to > from) else {
        return Ok(Decision::Current);
    };
    let version = offer.version.clone();
    let asked = force || (request.install > 0 && now - request.install <= REQUEST_TTL_MS);
    let failed = |last: &&Status| {
        last.state == "failed"
            && last.target.as_deref() == Some(&version)
            && now - last.at < RETRY_FAILED_MS
    };
    if !asked && previous.as_ref().is_some_and(failed) {
        return Ok(Decision::Held(version));
    }
    if !asked && !request.auto {
        return Ok(Decision::Available(version));
    }
    Ok(Decision::Install(version, offered.clone()))
}

fn explain(error: update::Error) -> &'static str {
    match error {
        update::Error::Signature => "The update feed's signature does not match the update key.",
        update::Error::Version => "The update feed names no valid version.",
        update::Error::Location => {
            "A package in the update feed is not where releases are published."
        }
        update::Error::Size => "A package in the update feed has no valid size.",
        update::Error::Hash => "A package in the update feed has no valid SHA-256.",
        _ => "The update feed is not a signed manifest.",
    }
}

/// The feed, checked against the update key.
pub(crate) async fn fetch_offer() -> Result<Offer, Failure> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let url =
        seam("INVID_VOICE_UPDATE_FEED").unwrap_or_else(|| format!("{}{FEED}", update::ORIGIN));
    let key = seam("INVID_VOICE_UPDATE_KEY").unwrap_or_else(|| update::KEY.to_owned());
    let key = STANDARD.decode(key)?;
    let text = tokio::time::timeout(
        Duration::from_secs(30),
        fetch::get(&format!("{url}?t={}", now()), 64 * 1024),
    )
    .await
    .map_err(|_| "The update feed did not answer.")?
    .map_err(|problem| format!("The update feed could not be read: {problem}"))?;
    Ok(update::read(&text, &key, &origin()).map_err(explain)?)
}

/// Downloads a package into `dir`, refusing it unless its size and SHA-256
/// match the signed feed.
async fn download(item: &Package, dir: &Path) -> Result<PathBuf, Failure> {
    let name = item.url.rsplit('/').next().unwrap_or("");
    let plain = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if !name.starts_with("invid-voice-server-")
        || !plain
        || !(name.ends_with(".zip") || name.ends_with(".tar.gz"))
    {
        return Err(format!("Unexpected package name: {name}").into());
    }
    let path = dir.join(name);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    let received = tokio::time::timeout(
        Duration::from_secs(15 * 60),
        fetch::download(&item.url, &mut file, item.size),
    )
    .await
    .map_err(|_| format!("Downloading {name} took too long."))?
    .map_err(|problem| format!("Downloading {name} failed: {problem}."))?;
    drop(file);
    if received != item.size {
        return Err(format!("{name} is {received} bytes; the feed says {}.", item.size).into());
    }
    // Read back from disk: what is checked is what will be unpacked.
    let stored = std::fs::File::open(&path)?;
    let checked = tokio::task::spawn_blocking({
        let item = item.clone();
        move || item.verify(stored)
    })
    .await?;
    checked.map_err(|_| format!("{name} does not match the SHA-256 in the signed feed."))?;
    Ok(path)
}

/// .NET's ZipFile, which refuses entries that would land outside the folder.
const EXTRACT_ZIP: &str = "$in = $env:INVID_VOICE_INPUT | ConvertFrom-Json
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::ExtractToDirectory($in.zip, $in.dir)";

/// Unpacks a package into `dir` and returns its one top folder, checked
/// against the version.
fn unpack(file: &Path, dir: &Path, version: &str) -> Result<PathBuf, Failure> {
    let into = dir.join("unpacked");
    std::fs::create_dir_all(&into)?;
    let failed = |said: &str| {
        let tail: Vec<&str> = said.trim().lines().rev().take(2).collect();
        format!(
            "Unpacking the update failed: {}",
            tail.into_iter().rev().collect::<Vec<_>>().join(" ")
        )
    };
    if file.extension().is_some_and(|kind| kind == "zip") {
        let input =
            json!({"zip": file.to_string_lossy(), "dir": into.to_string_lossy()}).to_string();
        let ran = crate::windows::powershell(EXTRACT_ZIP, &input, Duration::from_secs(600));
        if ran.code != 0 {
            return Err(failed(&format!("{}\n{}", ran.stdout, ran.stderr)).into());
        }
    } else {
        let ran = std::process::Command::new("tar")
            .arg("-xzf")
            .arg(file)
            .arg("-C")
            .arg(&into)
            .arg("--no-same-owner")
            .output()?;
        if !ran.status.success() {
            return Err(failed(&String::from_utf8_lossy(&ran.stderr)).into());
        }
    }
    let top: Vec<_> = std::fs::read_dir(&into)?.collect::<Result<_, _>>()?;
    let [only] = top.as_slice() else {
        return Err("The update package should hold one folder.".into());
    };
    let folder = only.path();
    let packaged = std::fs::read_to_string(folder.join("VERSION")).unwrap_or_default();
    if packaged.trim() != version {
        return Err(format!("The package says it is {}, not {version}.", packaged.trim()).into());
    }
    Ok(folder)
}

/// Whether this process may install: root, or on Windows elevated or SYSTEM.
fn elevated() -> bool {
    if cfg!(windows) {
        return crate::windows::is_elevated();
    }
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let uid = status.lines().find_map(|line| line.strip_prefix("Uid:"));
    uid.and_then(|ids| ids.split_whitespace().nth(1)) == Some("0")
}

/// Installed from a release package, so it can update itself.
pub fn packaged() -> bool {
    if cfg!(windows) {
        return crate::windows::installed().is_some();
    }
    let Ok(prefix) = prefix().canonicalize() else {
        return false;
    };
    let here = (std::env::current_exe().ok()).and_then(|path| path.canonicalize().ok());
    cfg!(target_os = "linux")
        && prefix.join("invid-voice").exists()
        && here.is_some_and(|here| here.starts_with(&prefix))
}

/// The package's installer, with its output passed through.
fn install(script: &Path) -> Result<(), String> {
    let ran = std::process::Command::new("/bin/sh")
        .arg(script)
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::piped())
        .output()
        .map_err(|problem| problem.to_string())?;
    let said = String::from_utf8_lossy(&ran.stderr);
    eprint!("{said}");
    if ran.status.success() {
        return Ok(());
    }
    let tail: Vec<&str> = said.trim().lines().rev().take(3).collect();
    let tail = tail.into_iter().rev().collect::<Vec<_>>().join(" ");
    Err(if tail.is_empty() {
        format!("the installer ended with {}", ran.status)
    } else {
        tail
    })
}

/// How long after the updater reported `installing` a stop is taken to be
/// its installer's: a failed or finished install reports again sooner.
const INSTALLING_MS: i64 = 15 * 60_000;

/// Whether the privileged updater is installing a new version now, so the
/// server stopping is the update (`closing` with kind `update`).
pub fn installing(data: &Path) -> bool {
    read_status(&paths(data)).is_some_and(|status| {
        status.state == "installing" && (now() - status.at).abs() < INSTALLING_MS
    })
}

/// `invid-voice update run`. Checks the feed, and when an update is due
/// downloads, checks and unpacks it, runs the package's installer and
/// reports the outcome. Returns the exit code.
pub async fn run(data: &Path, force: bool) -> u8 {
    let fail = |message: &str| {
        eprintln!("{message}");
        1
    };
    let Some(platform) = platform() else {
        return fail("Updates are published for 64-bit Windows and Linux only.");
    };
    let windows = platform == Platform::WindowsX64;
    if !elevated() {
        return fail(match windows {
            true => "Run this elevated, or use the tray's Check for updates.",
            false => "Run this as root: sudo invid-voice update run",
        });
    }
    if windows && crate::windows::installed().is_none() {
        return fail(
            "This copy was not installed from the Windows package, so it cannot update itself.",
        );
    }
    if !windows && !prefix().join("invid-voice").exists() {
        return fail(
            "This copy was not installed from the Linux package, so it cannot update itself.",
        );
    }
    let paths = paths(data);
    let current = current_version();
    let previous = read_status(&paths);
    let request = read_request(&paths);
    let started = now();
    let base = Status {
        state: "checking".into(),
        current: current.clone(),
        latest: previous.as_ref().and_then(|last| last.latest.clone()),
        target: previous.as_ref().and_then(|last| last.target.clone()),
        message: String::new(),
        checked_at: previous.as_ref().and_then(|last| last.checked_at),
        at: started,
    };
    let report = |status: Status| {
        if let Err(problem) = write_status(&paths, &status) {
            eprintln!("The update status could not be written: {problem}");
        }
    };
    report(base.clone());
    let decision = match fetch_offer().await {
        Ok(offer) => decide(
            &offer,
            &current,
            platform,
            request,
            previous.as_ref(),
            started,
            force,
        )
        .map(|decision| (offer.version, decision)),
        Err(problem) => Err(problem.to_string()),
    };
    let (latest, decision) = match decision {
        Ok(found) => found,
        Err(problem) => {
            // A failed check changes nothing; show it, keep the last result otherwise.
            let state = match &previous {
                Some(last) if last.state != "checking" => last.state.clone(),
                _ => "failed".to_owned(),
            };
            report(Status {
                state,
                message: format!("Checking for updates failed: {problem}"),
                at: now(),
                ..base
            });
            return fail(&problem);
        }
    };
    let checked = Status {
        latest: Some(latest),
        checked_at: Some(now()),
        ..base
    };
    if request.check > 0 || request.install > 0 {
        let _ = write_request(&paths, |asked| (asked.check, asked.install) = (0, 0));
    }
    let (target, package) = match decision {
        Decision::Current => {
            report(Status {
                state: "current".into(),
                at: now(),
                ..checked
            });
            println!("Invid Voice Server {current} is up to date.");
            return 0;
        }
        Decision::Available(version) => {
            report(Status {
                state: "available".into(),
                at: now(),
                ..checked
            });
            println!(
                "Version {version} is available. Updates are not installed automatically on this server."
            );
            return 0;
        }
        Decision::Held(version) => {
            let (message, at) =
                previous.map_or((String::new(), now()), |last| (last.message, last.at));
            report(Status {
                state: "failed".into(),
                target: Some(version.clone()),
                message,
                at,
                ..checked
            });
            println!(
                "The update to {version} failed recently; it is tried again a day later, or now with Install now."
            );
            return 0;
        }
        Decision::Install(version, package) => (version, package),
    };
    // Windows: beside the program folder, so administrators only; update.ps1
    // removes it once the installer has run.
    let made = match &paths.staging {
        Some(staging) => fresh(staging).map(|()| staging.clone()),
        None => tempdir(),
    };
    let staging = match made {
        Ok(staging) => staging,
        Err(problem) => return fail(&format!("No folder to download into: {problem}")),
    };
    let stage = |state: &str, message: String| Status {
        state: state.into(),
        target: Some(target.clone()),
        message,
        at: now(),
        ..checked.clone()
    };
    let outcome: Result<bool, String> = async {
        report(stage("downloading", String::new()));
        println!("Downloading Invid Voice Server {target}…");
        let file = download(&package, &staging)
            .await
            .map_err(|problem| problem.to_string())?;
        let folder = unpack(&file, &staging, &target).map_err(|problem| problem.to_string())?;
        report(stage("installing", String::new()));
        if windows {
            // update.ps1 takes it from here.
            println!("ready {}", folder.display());
            println!("target {target}");
            return Ok(false);
        }
        println!("Installing {target}…");
        install(&folder.join("install.sh"))
            .map_err(|problem| format!("Installing {target} failed: {problem}"))
            .map(|()| true)
    }
    .await;
    if paths.staging.is_none() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    match outcome {
        Ok(false) => 0,
        Ok(true) => {
            report(stage("done", String::new()));
            println!("Updated to {target}.");
            0
        }
        Err(problem) => {
            let shown = problem
                .strip_prefix(&format!("Installing {target} failed: "))
                .unwrap_or(&problem);
            report(stage("failed", shown.to_owned()));
            fail(&problem)
        }
    }
}

/// A new folder only root can read, for the download.
fn tempdir() -> std::io::Result<PathBuf> {
    let name = format!(
        "invid-voice-update-{}",
        crate::store::token(9).map_err(|problem| std::io::Error::other(problem.to_string()))?
    );
    let dir = std::env::temp_dir().join(name);
    let builder = &mut std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&dir)?;
    Ok(dir)
}

/// The Windows staging folder, emptied. A link there is removed, not followed.
fn fresh(dir: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(found) if found.is_dir() => std::fs::remove_dir_all(dir)?,
        Ok(_) => std::fs::remove_file(dir).or_else(|_| std::fs::remove_dir(dir))?,
        Err(problem) if problem.kind() == std::io::ErrorKind::NotFound => {}
        Err(problem) => return Err(problem),
    }
    std::fs::create_dir(dir)
}

/// `invid-voice update finish --target <version> --result ok|failed`:
/// update.ps1's report, made by whichever version is installed after the
/// installer ran. Returns the exit code.
pub fn finish(data: &Path, target: Option<&str>, result: Option<&str>) -> u8 {
    let (Some(target), Some(result @ ("ok" | "failed"))) = (target, result) else {
        eprintln!("Usage: invid-voice update finish --target <version> --result ok|failed");
        return 1;
    };
    if update::version(target).is_err() {
        eprintln!("Usage: invid-voice update finish --target <version> --result ok|failed");
        return 1;
    }
    let paths = paths(data);
    let previous = read_status(&paths);
    let status = finished(
        &current_version(),
        target,
        result == "ok",
        previous.as_ref(),
        now(),
    );
    let ok = status.state == "done";
    if let Err(problem) = write_status(&paths, &status) {
        eprintln!("The update status could not be written: {problem}");
        return 1;
    }
    u8::from(!ok)
}

/// The status after the installer: done only when it said so and the
/// version running is the one it was to install.
fn finished(current: &str, target: &str, ok: bool, previous: Option<&Status>, at: i64) -> Status {
    let ok = ok && current == target;
    Status {
        state: if ok { "done" } else { "failed" }.into(),
        current: current.to_owned(),
        latest: previous
            .and_then(|last| last.latest.clone())
            .or_else(|| Some(target.to_owned())),
        target: Some(target.to_owned()),
        message: match ok {
            true => String::new(),
            false => format!(
                "The installer did not finish; version {current} is running. See the update log in the logs folder."
            ),
        },
        checked_at: previous.and_then(|last| last.checked_at),
        at,
    }
}

/// `invid-voice update check`: says whether a newer version is published.
pub async fn check() -> Result<String, Failure> {
    let offer = fetch_offer().await?;
    let current = current_version();
    let newer = match (
        update::version(&current),
        update::version(&offer.version),
        platform(),
    ) {
        (Ok(from), Ok(to), Some(platform)) => to > from && offer.package(platform).is_some(),
        _ => false,
    };
    Ok(match newer {
        true => format!(
            "Version {} is available (this is {current}).",
            offer.version
        ),
        false => format!("Invid Voice Server {current} is up to date."),
    })
}

/// Whether the panel can start a check now, and if not, why.
fn check_now() -> (bool, &'static str) {
    if !packaged() {
        return (
            false,
            "Updates install only on a server installed from a release package.",
        );
    }
    // In tray mode the server runs as the signed-in user, who may not start
    // the SYSTEM task.
    if cfg!(windows) && crate::windows::running() != "service" {
        return (
            false,
            "In tray mode, use Check for updates in the tray icon's menu (Windows asks for administrator rights).",
        );
    }
    (true, "")
}

/// What the panel shows of updates.
pub fn info(data: &Path, auto: bool) -> Value {
    let (available, reason) = check_now();
    json!({"current": current_version(), "packaged": packaged(), "auto": auto, "status": read_status(&paths(data)),
        "checkNow": {"available": available, "reason": reason}})
}

/// Passes the setting to the privileged side. Never fatal.
pub fn sync_auto(data: &Path, auto: bool) {
    if packaged() {
        // If the data folder is not writable here the privileged side installs automatically.
        let _ = write_request(&paths(data), |asked| asked.auto = auto);
    }
}

/// The panel's Check now (and Install now, which installs even with
/// automatic updates off). On Linux the write itself starts the update unit;
/// on Windows (service mode, so this runs as SYSTEM) the task is started.
pub fn request(data: &Path, install: bool) -> Result<(), String> {
    let (available, reason) = check_now();
    if !available {
        return Err(reason.to_owned());
    }
    let paths = paths(data);
    let busy = |status: &Status| {
        ["checking", "downloading", "installing"].contains(&status.state.as_str())
            && now() - status.at < REQUEST_TTL_MS
    };
    if read_status(&paths).as_ref().is_some_and(busy) {
        return Err("An update check is already under way.".into());
    }
    let at = now();
    write_request(&paths, |asked| {
        asked.check = at;
        if install {
            asked.install = at;
        }
    })
    .map_err(|problem| format!("The update request could not be written: {problem}"))?;
    if cfg!(windows) {
        let ran = crate::windows::run(
            &crate::windows::system32("schtasks.exe"),
            &["/Run", "/TN", crate::windows::UPDATE_TASK],
            None,
            Duration::from_secs(30),
        );
        if ran.code != 0 {
            return Err(format!(
                "Windows would not start the update task ({}).",
                ran.tail(2)
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(version: &str) -> Offer {
        let package = Package {
            url: String::new(),
            size: 1,
            sha256: String::new(),
        };
        Offer {
            version: version.into(),
            linux: Some(package),
            windows: None,
        }
    }

    #[test]
    fn a_newer_version_installs_when_automatic_or_asked_for() {
        let linux = Platform::LinuxX64;
        let quiet = Asked {
            auto: true,
            check: 0,
            install: 0,
        };
        let manual = Asked {
            auto: false,
            ..quiet
        };
        let decided = |offer: &Offer, current, request, previous: Option<&Status>, force| {
            decide(
                offer,
                current,
                linux,
                request,
                previous,
                1_000_000_000,
                force,
            )
        };
        assert_eq!(
            decided(&offer("1.1.0"), "1.1.0", quiet, None, false),
            Ok(Decision::Current)
        );
        assert_eq!(
            decided(&offer("1.1.1"), "1.1.2", quiet, None, true),
            Ok(Decision::Current)
        );
        assert_eq!(
            decide(
                &offer("1.1.1"),
                "1.1.0",
                Platform::WindowsX64,
                quiet,
                None,
                0,
                true
            ),
            Ok(Decision::Current)
        );
        assert!(
            matches!(decided(&offer("1.1.1"), "1.1.0", quiet, None, false), Ok(Decision::Install(version, _)) if version == "1.1.1")
        );
        assert_eq!(
            decided(&offer("1.1.1"), "1.1.0", manual, None, false),
            Ok(Decision::Available("1.1.1".into()))
        );
        assert!(matches!(
            decided(&offer("1.1.1"), "1.1.0", manual, None, true),
            Ok(Decision::Install(..))
        ));
        // Install now counts for half an hour.
        let asked = Asked {
            install: 1_000_000_000 - REQUEST_TTL_MS,
            ..manual
        };
        assert!(matches!(
            decided(&offer("1.1.1"), "1.1.0", asked, None, false),
            Ok(Decision::Install(..))
        ));
        let stale = Asked {
            install: asked.install - 1,
            ..manual
        };
        assert_eq!(
            decided(&offer("1.1.1"), "1.1.0", stale, None, false),
            Ok(Decision::Available("1.1.1".into()))
        );
        // A version that failed is left alone for a day, unless someone asks.
        let failed = Status {
            state: "failed".into(),
            current: "1.1.0".into(),
            latest: None,
            target: Some("1.1.1".into()),
            message: "no".into(),
            checked_at: None,
            at: 1_000_000_000 - RETRY_FAILED_MS + 1,
        };
        assert_eq!(
            decided(&offer("1.1.1"), "1.1.0", quiet, Some(&failed), false),
            Ok(Decision::Held("1.1.1".into()))
        );
        assert!(matches!(
            decided(&offer("1.1.1"), "1.1.0", asked, Some(&failed), false),
            Ok(Decision::Install(..))
        ));
        assert!(matches!(
            decided(&offer("1.1.2"), "1.1.0", quiet, Some(&failed), false),
            Ok(Decision::Install(..))
        ));
        let older = Status {
            at: failed.at - 1,
            ..failed.clone()
        };
        assert!(matches!(
            decided(&offer("1.1.1"), "1.1.0", quiet, Some(&older), false),
            Ok(Decision::Install(..))
        ));
        // The native server is reached only from the bridge.
        assert!(matches!(
            decided(&offer("1.1.0"), "1.0.0", quiet, None, false),
            Ok(Decision::Install(..))
        ));
        assert_eq!(
            decided(&offer("1.1.0"), "0.5.4", quiet, None, false),
            Err("Install Invid Voice Server 1.0.0 before upgrading to the native server.".into())
        );
        assert_eq!(
            decided(&offer("1.0.1"), "1.0.0", quiet, None, false),
            Err("Unsupported bridge version.".into())
        );
        assert!(matches!(
            decided(&offer("1.0.0"), "0.5.4", quiet, None, false),
            Ok(Decision::Install(..))
        ));
    }

    #[test]
    fn windows_keeps_the_1_0_0_files_and_reports_the_installer() {
        let layout = crate::windows::layout("C:\\Program Files\\Invid Voice Server");
        let placed = windows_paths(Path::new("data"), &layout);
        assert_eq!(
            placed.status,
            PathBuf::from("C:\\Program Files\\Invid Voice Server\\state\\update.json")
        );
        assert_eq!(
            placed.request,
            Path::new("data").join("update-request.json")
        );
        assert_eq!(
            placed.staging,
            Some(PathBuf::from(
                "C:\\Program Files\\Invid Voice Server.update"
            ))
        );
        // Off Windows, the data folder, and no staging folder.
        if !cfg!(windows) {
            assert_eq!(paths(Path::new("data")).staging, None);
        }
        let last = Status {
            state: "installing".into(),
            current: "1.1.0".into(),
            latest: Some("1.1.1".into()),
            target: Some("1.1.1".into()),
            message: String::new(),
            checked_at: Some(3),
            at: 4,
        };
        let done = finished("1.1.1", "1.1.1", true, Some(&last), 9);
        assert_eq!(
            done,
            Status {
                state: "done".into(),
                current: "1.1.1".into(),
                message: String::new(),
                at: 9,
                ..last.clone()
            }
        );
        // The old version put back, or an installer that said it failed.
        let back = finished("1.1.0", "1.1.1", true, Some(&last), 9);
        assert_eq!(
            (back.state.as_str(), back.current.as_str()),
            ("failed", "1.1.0")
        );
        assert!(back.message.contains("version 1.1.0 is running"));
        assert_eq!(finished("1.1.1", "1.1.1", false, None, 9).state, "failed");
        // With no earlier status (a new program folder), the target is the latest.
        assert_eq!(
            finished("1.1.1", "1.1.1", true, None, 9).latest.as_deref(),
            Some("1.1.1")
        );
        // Bad reports are refused before anything is written.
        let dir =
            std::env::temp_dir().join(format!("invid-finish-{}", crate::store::token(8).unwrap()));
        std::fs::create_dir(&dir).unwrap();
        assert_eq!(finish(&dir, Some("1.1"), Some("ok")), 1);
        assert_eq!(finish(&dir, Some("1.1.1"), Some("maybe")), 1);
        assert_eq!(finish(&dir, None, Some("ok")), 1);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        assert_eq!(finish(&dir, Some("9.9.9"), Some("ok")), 1);
        assert_eq!(read_status(&paths(&dir)).unwrap().state, "failed");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn status_and_requests_survive_a_round_trip_and_bad_files() {
        let dir =
            std::env::temp_dir().join(format!("invid-updater-{}", crate::store::token(8).unwrap()));
        std::fs::create_dir(&dir).unwrap();
        let paths = paths(&dir);
        assert_eq!(read_status(&paths), None);
        assert_eq!(
            read_request(&paths),
            Asked {
                auto: true,
                check: 0,
                install: 0
            }
        );
        let status = Status {
            state: "available".into(),
            current: "1.1.0".into(),
            latest: Some("1.1.1".into()),
            target: None,
            message: String::new(),
            checked_at: Some(5),
            at: 7,
        };
        write_status(&paths, &status).unwrap();
        assert_eq!(read_status(&paths), Some(status));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        assert_eq!(parse_status(r#"{"state":"paused","at":1}"#), None);
        assert_eq!(
            parse_status(r#"{"state":"done","at":1,"current":"../x","latest":7}"#)
                .unwrap()
                .current,
            ""
        );
        // The first write makes the file; one that changes nothing does not touch it.
        assert!(write_request(&paths, |asked| asked.auto = true).unwrap());
        assert!(!write_request(&paths, |asked| asked.auto = true).unwrap());
        assert!(write_request(&paths, |asked| asked.check = 9).unwrap());
        assert_eq!(
            read_request(&paths),
            Asked {
                auto: true,
                check: 9,
                install: 0
            }
        );
        std::fs::write(
            &paths.request,
            r#"{"auto":false,"check":-4,"install":"soon"}"#,
        )
        .unwrap();
        assert_eq!(
            read_request(&paths),
            Asked {
                auto: false,
                check: 0,
                install: 0
            }
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
