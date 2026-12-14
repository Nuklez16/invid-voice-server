//! Read-only maintenance command for staged database copies.
#![forbid(unsafe_code)]
use std::{env, path::Path, process::ExitCode};

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [command, path] = args.as_slice() else {
        return usage();
    };
    if command != "check-database" {
        return usage();
    }
    match invid_control::check_database(Path::new(path)) {
        Ok(()) => {
            println!("Schema 11, integrity, foreign keys and server ID checked.");
            ExitCode::SUCCESS
        }
        Err(_) => {
            eprintln!("Database check failed. Keep the original installation intact.");
            ExitCode::FAILURE
        }
    }
}

fn usage() -> ExitCode {
    eprintln!("Usage: invid-control check-database <snapshot.db>");
    ExitCode::from(2)
}
