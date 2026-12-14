# Voice Server upgrade path

[Tracker #23](https://github.com/Nuklez16/invid-voice-server/issues/23) covers two releases. Both are unreleased. Keep the signed update keys, platform paths and Protocol 2.

| Stage | Existing installation | Required result |
|---|---|---|
| 1.0.0 | New install or supported legacy server | Retain bundled Node, compiled panel and native relay. Start on the original data with schema 11 and the existing server ID. |
| 1.1.0 | Verified 1.0.0 installation | Replace Node with native services only after parity, permission, data recovery and load tests pass. |

Legacy clients read `voice-server/latest.json`. After approval the bridge publisher must first seed `voice-server/stable-v1.json`, verify the public copy, then expose the same signed 1.0.0 release at the legacy URL. Keep that release and its packages available indefinitely. Only the second URL advances to 1.1.0. Both are stable feeds. Do not publish a 1.0.x substitute. Neither forced updates nor a missing installation qualify for a direct native upgrade.

## Recovery

Use the signed updater for upgrades. Manual archives still need independent provenance verification before running any installer. Version and SQLite checks cannot authenticate a package.

The Debian installer locks the operation, stages the program, stops the service, validates the data and copies it under `/var/lib/invid-voice-before-upgrade.*` with restrictive access. Inspect free space first. The private copy includes the database, WAL if present, keys, files and configuration stored in the data directory. Service units are saved separately. Externally configured certificate files stay at their original locations. A healthy start requires the current service PID and version, working certificate configuration, panel, listener and relay. Intentionally disabled voice may stay disabled.

Windows uses a private `InvidVoice-before-upgrade-*` folder in ProgramData. The installer attempts to restore the previous service or tray mode on failure. Verify ACLs, process shutdown, junction handling, Windows service accounts and tray user access on each Windows target before deployment.

On a failed start the installer attempts to stop the candidate, retain the changed directory as `failed-data`, restore the snapshot and restart the old application. The restored server resumes at the snapshot. Later writes are quarantined and require operator reconciliation. Never overwrite a running installation with an old snapshot. On an interrupted transaction keep both program trees and all data copies. Stop writers, identify the last consistent pair and validate a copy before restoration. Do not delete the only surviving backup to clear a staging error. Snapshots contain secrets and need protected storage and manual retention management.

## Evidence on Debian 13 x64, 15 December 2026

- TypeScript checks, 139 Node tests, 10 Cargo tests, Clippy and the database fixture passed. The native command `invid-control check-bridge <program-directory> <snapshot.db>` requires matching VERSION and package identity, schema 11, integrity, foreign keys and a server ID. It checks compatibility only. Wiring it into a native installer remains pending.
- Built internal TAR.GZ, ZIP and NSIS setup files using the isolated packaging tree `native/target/bridge-build/dist`. The ZIP passed CRC checks and the installer and upgrade sources matched the checkout. No production signatures or manifests were made.
- In a disposable root-capable environment, run `bash test/bridge-linux.sh <trusted-0.5.4.tar.gz> <trusted-1.0.0.tar.gz>`. The test ran real application and relay binaries on loopback with simulated systemd and account management. It passed a failed start, restoration and retry. The certificate and server ID were retained. A database table and file created during the failed start survived only in the recovery copy.
- The desktop engine ran 12 encrypted integration tests against each packaged server. This used synthetic voice input. No hardware latency conclusion follows.

Real systemd, Windows, signed installed upgrades, interruption recovery, populated archive migrations, full native server operation, panel and permissions parity, hardware and 512-client acceptance are outstanding. Follow the [migration ledger](native-migration.md) for the rest of the acceptance gates. After approval deploy compatible server support before desktops at each stage. Require a separate readiness review before advancing the native feed.

## Bridge measurements

The [1.0.0 samples](../benchmarks/package-1.0.0.json) use the same Debian development host and polling method as the [0.5.4 baseline](native-migration.md#baseline). The package was built from the runtime and installer sources at b2e7932, SHA-256 9ad874187e04db8742ba3f350720b1969cc9ceb315513cafef4590f0ee14d281. Concurrent test activity was present. No system service or production data was used.

| Package | First panel ms | Warm median ms | Warm private KiB | Warm summed RSS KiB | Idle % of one core |
|---|---:|---:|---:|---:|---:|
| 0.5.4 | 328.68 | 315.18 | 122904 | 128268 | 0.0 |
| 1.0.0 | 394.39 | 315.77 | 123936 | 129592 | 0.1 |

The first observation suggested a startup regression. To check it, run `python3 benchmarks/legacy.py --package <old> --compare-fresh <bridge>` with verified extracted directories and only loopback available. [Eight fresh data directories per version](../benchmarks/fresh-bridge.json) with alternating launch order gave medians of 419.06 ms and 418.20 ms respectively. The initial difference did not reproduce consistently. Filesystem caches remained warm. These measurements end at panel availability. They do not establish relay readiness, voice latency or native performance.
