//! Offline compatibility probe. The supplied version is a test input only.
use invid_control::update::{Platform, verify};
use std::{env, fs::File, process::ExitCode};
fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [platform, version, feed, archive] = args.as_slice() else {
        eprintln!("Usage: check_package <linux-x64|win-x64> <from-version> <feed> <archive>");
        return ExitCode::from(2);
    };
    let Some(version) = version.to_str() else {
        return ExitCode::from(2);
    };
    let platform = match platform.to_str() {
        Some("linux-x64") => Platform::LinuxX64,
        Some("win-x64") => Platform::WindowsX64,
        _ => return ExitCode::from(2),
    };
    let (Ok(feed), Ok(archive)) = (File::open(feed), File::open(archive)) else {
        return ExitCode::FAILURE;
    };
    match verify(feed, archive, platform, version) {
        Ok(v) => {
            println!("Verified {v}");
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("Rejected package ({reason:?})");
            ExitCode::FAILURE
        }
    }
}
