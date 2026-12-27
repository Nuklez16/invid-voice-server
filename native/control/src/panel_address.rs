//! Where the web panel is, for the tray icon and the installers. They don't
//! open the database, so once the panel is listening the server writes the
//! address to open to a small file, `{ "url": "http://127.0.0.1:9988", "port": 9988 }`:
//!
//! - run as the Windows service: `state\panel.json` in the program folder,
//!   beside the other files the tray reads. The data folder is closed to it.
//! - run by the tray, on Linux or by hand: `panel.json` in the data folder,
//!   which is all the server may write to.
use crate::windows::{self, Mode};
use serde_json::{Value, json};
use std::{
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

const FILE: &str = "panel.json";

/// Where a server that has not said otherwise has its panel.
pub const DEFAULT: &str = "http://127.0.0.1:9988";

/// The address to open on this machine for a panel listening on `host`.
/// HTTP only on the loopback, as it is served.
pub fn url(host: IpAddr, port: u16) -> String {
    let scheme = if host.is_loopback() { "http" } else { "https" };
    let reached = match host {
        IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
        IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
        host => host,
    };
    format!("{scheme}://{}", SocketAddr::new(reached, port))
}

/// The file for a server run as `service`, installed on Windows or not.
fn file(data: &Path, installed: Option<&windows::Layout>, service: bool) -> PathBuf {
    match installed {
        Some(layout) if service => layout.panel_file.clone().into(),
        _ => data.join(FILE),
    }
}

/// The file this running server writes.
fn own_file(data: &Path) -> PathBuf {
    file(
        data,
        windows::installed().as_ref(),
        windows::running() == "service",
    )
}

/// Written whole and renamed into place, so a reader never sees half of it.
fn write(file: &Path, url: &str, port: u16) -> std::io::Result<()> {
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let temporary = file.with_extension(format!("{}.tmp", std::process::id()));
    std::fs::write(
        &temporary,
        format!("{}\n", json!({"url": url, "port": port})),
    )?;
    // Windows refuses to replace a file while the tray is reading it.
    let mut tries = 0;
    loop {
        match std::fs::rename(&temporary, file) {
            Err(_) if tries < 5 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(problem) => {
                let _ = std::fs::remove_file(&temporary);
                return Err(problem);
            }
            Ok(()) => return Ok(()),
        }
    }
}

/// Says where the panel now listens.
pub(crate) fn publish(data: &Path, host: IpAddr, port: u16) -> std::io::Result<()> {
    write(&own_file(data), &url(host, port), port)
}

/// The panel did not open: nothing should point at where it was before.
pub(crate) fn forget(data: &Path) {
    let _ = std::fs::remove_file(own_file(data));
}

/// The address in the file, if it is one a server writes. In tray mode the
/// tray's account can change the file, and an administrator's installer opens
/// what this returns, so nothing but `http(s)://<ip>:<port>` is accepted.
fn parse(text: &str) -> Option<String> {
    let value: Value = serde_json::from_str(text).ok()?;
    let (scheme, rest) = value["url"].as_str()?.split_once("://")?;
    let at: SocketAddr = rest.parse().ok()?;
    (matches!(scheme, "http" | "https") && at.port() != 0).then(|| format!("{scheme}://{at}"))
}

fn read(file: &Path) -> Option<String> {
    let mut text = String::new();
    std::fs::File::open(file)
        .ok()?
        .take(4096)
        .read_to_string(&mut text)
        .ok()?;
    parse(&text)
}

/// Where the installed server last said its panel is, else the default.
pub fn current(data: &Path) -> String {
    let installed = windows::installed();
    let service = (installed.as_ref())
        .is_some_and(|l| windows::read_mode_file(l).is_none_or(|mode| mode.mode != Mode::Tray));
    read(&file(data, installed.as_ref(), service)).unwrap_or_else(|| DEFAULT.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_address_to_open_is_one_this_machine_reaches() {
        for (host, port, shown) in [
            ("127.0.0.1", 9988, DEFAULT),
            ("127.0.0.1", 80, "http://127.0.0.1:80"),
            ("::1", 9000, "http://[::1]:9000"),
            // Every address: served over TLS, opened here on the loopback.
            ("0.0.0.0", 9000, "https://127.0.0.1:9000"),
            ("::", 9000, "https://[::1]:9000"),
            ("192.168.1.5", 9988, "https://192.168.1.5:9988"),
            ("2001:db8::7", 9988, "https://[2001:db8::7]:9988"),
        ] {
            assert_eq!(url(host.parse().unwrap(), port), shown);
        }
    }

    #[test]
    fn the_file_is_where_its_reader_may_look() {
        let layout = windows::layout("C:\\Program Files\\Invid Voice Server");
        let data = Path::new("data");
        assert_eq!(
            file(data, Some(&layout), true),
            Path::new("C:\\Program Files\\Invid Voice Server\\state\\panel.json")
        );
        assert_eq!(file(data, Some(&layout), false), data.join("panel.json"));
        assert_eq!(file(data, None, true), data.join("panel.json"));
    }

    #[test]
    fn the_file_is_written_whole_replaced_and_read_back() {
        let dir =
            std::env::temp_dir().join(format!("invid-panel-{}", crate::store::token(8).unwrap()));
        assert_eq!(current(&dir), DEFAULT);
        publish(&dir, "127.0.0.1".parse().unwrap(), 9000).unwrap();
        assert_eq!(current(&dir), "http://127.0.0.1:9000");
        publish(&dir, "0.0.0.0".parse().unwrap(), 9001).unwrap();
        let text = std::fs::read_to_string(dir.join(FILE)).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap(),
            json!({"url": "https://127.0.0.1:9001", "port": 9001})
        );
        assert_eq!(current(&dir), "https://127.0.0.1:9001");
        // No temporary file is left beside it.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        forget(&dir);
        assert_eq!(current(&dir), DEFAULT);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_a_panel_address_is_read() {
        let url = |url: &str| parse(&json!({"url": url, "port": 1}).to_string());
        assert_eq!(url("https://[::1]:9000"), Some("https://[::1]:9000".into()));
        for bad in [
            "",
            "calc.exe",
            "file://127.0.0.1:9988",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://example.org:9988",
            "http://127.0.0.1:9988/x",
            "http://127.0.0.1:9988\" & calc",
        ] {
            assert_eq!(url(bad), None, "{bad}");
        }
        assert_eq!(parse("{\"port\":9988}"), None);
        assert_eq!(parse("{\"url\":"), None);
    }
}
