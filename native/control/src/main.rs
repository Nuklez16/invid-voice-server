//! Maintenance and loopback admission command for staged database copies.
#![forbid(unsafe_code)]
use std::{env, path::Path, process::ExitCode};

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if let [command, db, cert, key, jwks] = args.as_slice()
        && command == "serve-staged-admission"
    {
        return match invid_control::discovery::run_with_keys(
            Path::new(db),
            Path::new(cert),
            Path::new(key),
            Some(Path::new(jwks)),
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => {
                eprintln!("Cannot start the loopback admission service.");
                ExitCode::FAILURE
            }
        };
    }
    if let [command, db, cert, key] = args.as_slice()
        && command == "serve-discovery"
    {
        return match invid_control::discovery::run(Path::new(db), Path::new(cert), Path::new(key)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => {
                eprintln!(
                    "Cannot serve discovery. Check the database snapshot, certificate, key and listener."
                );
                ExitCode::FAILURE
            }
        };
    }
    if let [command, prefix, data] = args.as_slice()
        && command == "check-new-install"
    {
        return match invid_control::check_new_install(Path::new(prefix), Path::new(data)) {
            Ok(()) => {
                println!("Program and data paths are vacant for a new installation.");
                ExitCode::SUCCESS
            }
            Err(_) => {
                eprintln!(
                    "Cannot confirm a clean installation. Preserve existing data and check the 1.0.0 upgrade path."
                );
                ExitCode::FAILURE
            }
        };
    }
    if let [command, prefix, db] = args.as_slice()
        && command == "check-bridge"
    {
        return match invid_control::check_bridge(Path::new(prefix), Path::new(db)) {
            Ok(()) => {
                println!("Found Server 1.0.0 and a compatible database snapshot.");
                ExitCode::SUCCESS
            }
            Err(_) => {
                eprintln!(
                    "Bridge check failed. Verify the 1.0.0 installation and snapshot before upgrading."
                );
                ExitCode::FAILURE
            }
        };
    }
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
    eprintln!("       invid-control check-bridge <program directory> <snapshot.db>");
    eprintln!("       invid-control check-new-install <program directory> <data directory>");
    eprintln!("       invid-control serve-discovery <snapshot.db> <chain.pem> <key.pem>");
    eprintln!(
        "       invid-control serve-staged-admission <writable test copy.db> <chain.pem> <key.pem> <trusted jwks>"
    );
    ExitCode::from(2)
}
