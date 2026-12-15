# Voice Server upgrade path

[Tracker #23](https://github.com/Nuklez16/invid-voice-server/issues/23) covers two releases. [Voice Server 1.0.0](https://github.com/Nuklez16/invid-voice-server/releases/tag/v1.0.0) was published on 15 December 2026 (Melbourne). The native successor remains in development. Keep the signed update keys, platform paths and Protocol 2.

| Stage | Existing installation | Required result |
|---|---|---|
| 1.0.0 | New install or supported legacy server | Retain bundled Node, compiled panel and native relay. Start on the original data with schema 11 and the existing server ID. |
| 1.1.0 | Verified 1.0.0 installation | Replace Node with native services only after parity, permission, data recovery and load tests pass. |

Legacy clients read `voice-server/latest.json`. After approval the bridge publisher must first seed `voice-server/stable-v1.json`, verify the public copy, then expose the same signed 1.0.0 release at the legacy URL. Keep that release and its packages available indefinitely. Only the second URL advances to 1.1.0. Both are stable feeds. Do not publish a 1.0.x substitute. A forced update or missing version file cannot skip the bridge. New operators with no installation or retained data may install 1.1.0 directly once released.

The separate native preflight `invid-control check-new-install <program directory> <data directory>` checks for absent program, data, .old and .new paths. It is read-only. The eventual installer must resolve the registered paths and check service registration, selected installation mode, retained backups and update ownership under an installation lock. It must reserve new paths exclusively. Ambiguous state needs recovery, never automatic initialisation. The published upgrade path continues to require 1.0.0 before a legacy server can receive 1.1.0.

## Recovery

Use the signed updater for upgrades. Manual archives still need independent provenance verification before running any installer. Version and SQLite checks cannot authenticate a package.

The Debian installer locks the operation, stages the program, stops the service, validates the data and copies it under `/var/lib/invid-voice-before-upgrade.*` with restrictive access. Inspect free space first. The private copy includes the database, WAL if present, keys, files and configuration stored in the data directory. Service units are saved separately. Externally configured certificate files stay at their original locations. A healthy start requires the current service PID and version, working certificate configuration, panel, listener and relay. Intentionally disabled voice may stay disabled.

Windows uses a private `InvidVoice-before-upgrade-*` folder in ProgramData. The installer attempts to restore the previous service or tray mode on failure. Verify ACLs, process shutdown, junction handling, Windows service accounts and tray user access on each Windows target before deployment.

On a failed start the installer attempts to stop the candidate, retain the changed directory as `failed-data`, restore the snapshot and restart the old application. The restored server resumes at the snapshot. Later writes are quarantined and require operator reconciliation. Never overwrite a running installation with an old snapshot. On an interrupted transaction keep both program trees and all data copies. Stop writers, identify the last consistent pair and validate a copy before restoration. Do not delete the only surviving backup to clear a staging error. Snapshots contain secrets and need protected storage and manual retention management.

## Evidence on Debian 13 x64, 15 December 2026

- TypeScript checks, 140 Node tests, 10 Cargo tests, Clippy and the database fixture passed. The native command `invid-control check-bridge <program-directory> <snapshot.db>` requires matching VERSION and package identity, schema 11, integrity, foreign keys and a server ID. It checks compatibility only. Wiring it into a native installer remains pending.
- Built internal TAR.GZ, ZIP and NSIS setup files using the isolated packaging tree `native/target/bridge-build/dist`. The ZIP passed CRC checks and the installer and upgrade sources matched the checkout. No production signatures or manifests were made.
- In a disposable root-capable environment, run `bash test/bridge-linux.sh <trusted-0.5.4.tar.gz> <trusted-1.0.0.tar.gz>`. The test ran real application and relay binaries on loopback with simulated systemd and account management. It passed a failed start, restoration and retry. The certificate and server ID were retained. A database table and file created during the failed start survived only in the recovery copy.
- The desktop engine ran 12 encrypted integration tests against each packaged server. This used synthetic voice input. No hardware latency conclusion follows.

For the bridge, Windows client editions, Server 2019, sudden power loss and final release verification remain open. For 1.1.0, native operation, full archive migration, permissions and panel parity, hardware and 512-client validation remain outstanding. Follow the [migration ledger](native-migration.md) for the rest of the acceptance gates. After approval deploy compatible server support before desktops at each stage. Require a separate readiness review before advancing the native feed.

## Bridge measurements

The [1.0.0 samples](../benchmarks/package-1.0.0.json) use the same Debian development host and polling method as the [0.5.4 baseline](native-migration.md#baseline). The package was built from the runtime and installer sources at b2e7932, SHA-256 9ad874187e04db8742ba3f350720b1969cc9ceb315513cafef4590f0ee14d281. Concurrent test activity was present. No system service or production data was used.

| Package | First panel ms | Warm median ms | Warm private KiB | Warm summed RSS KiB | Idle % of one core |
|---|---:|---:|---:|---:|---:|
| 0.5.4 | 328.68 | 315.18 | 122904 | 128268 | 0.0 |
| 1.0.0 | 394.39 | 315.77 | 123936 | 129592 | 0.1 |

The first observation suggested a startup regression. To check it, run `python3 benchmarks/legacy.py --package <old> --compare-fresh <bridge>` with verified extracted directories and only loopback available. [Eight fresh data directories per version](../benchmarks/fresh-bridge.json) with alternating launch order gave medians of 419.06 ms and 418.20 ms respectively. The initial difference did not reproduce consistently. Filesystem caches remained warm. These measurements end at panel availability. They do not establish relay readiness, voice latency or native performance.

## Installed Debian upgrade rehearsal

On 15 December 2026 (Melbourne), both Debian 12 and 13 x64 ran the real systemd units in private, volatile systemd-nspawn guests. Run as root on a disposable host with a clean debootstrap tree containing systemd-sysv, curl and iproute2.

```sh
bash test/systemd-bridge.sh ROOTFS VERIFIED_0.5.4_TAR_GZ CANDIDATE_TAR_GZ SIGNED_FEED_JSON
```

The production 0.5.4 updater read a locally supplied signed 1.0.0 feed and package. Only download transport was replaced. No live feed was changed. Both guests rejected a modified package on SHA-256 mismatch. A forced candidate start failure restored the previous program, data and certificate and quarantined writes from the failed start. A clean retry, restart, panel version, relay process, certificate comparison, update path and timer and offline data validation all passed. The candidate SHA-256 was `55b59de7a03806b085615b10d26aadc7ef44955c72c497989e680ce483cf1b24`.

Debian 12 exposed a dependency on GLIBC_2.38 in both the original relay and the first candidate. Restoring 0.5.4 restores that limitation on Debian 12. Its panel still runs. Rebuilding against a Debian 12 sysroot lowered the candidate relay requirement to GLIBC_2.34. Packaging now checks the actual Node and relay ELF requirements with binutils before archiving. Repeat the rehearsal on any newly built release archive. On both systems the 0.5.4 Store populated a member, role, override, channel, sealed message, attachment and channel file. A digest over the corresponding tables, server ID and both file contents matched after rollback, upgrade and restart. Random opaque fixture bytes validate preservation only. On a repeat run, both guests also matched the original certificate and data digest against both private pre-upgrade backups, one from the failed attempt and one from the successful retry. Abrupt power loss remains untested. The separate returning device check below exercises decryption.

## Returning device and Windows validation

On Debian 13 the desktop Playwright upgrade fixture used the packaged 0.5.4 and 1.0.0 runtimes and the same data directory. Two clients exchanged an encrypted message and picture on 0.5.4. After both closed and the server changed, the recipient reopened the message and image without the sender present. Certificate, server ID and public device bundles matched. See the [desktop reproduction steps](https://github.com/Nuklez16/invid-desktop-app/blob/8e43e53/docs/native/bridge.md). The client retained its existing browser profile. This does not cover GPUI import, rollback after new messages or a production updater download.

Run the following only inside a clean, disposable Windows x64 VM with an interactive desktop and an elevated 64-bit Windows PowerShell 5.1 session. Use a verified 0.5.4 Windows ZIP and the candidate ZIP. Authenticate the candidate digest against the signed update manifest independently before starting. The script checks file hashes but does not authenticate the manifest itself. Isolate the VM from production update feeds and discard the VM after inspection.

```powershell
.\test\windows-bridge.ps1 -LegacyZip $old -CandidateZip $new -CandidateSHA256 $verifiedDigest -Mode Service -DisposableGuest
```

Repeat from a clean snapshot with `-Mode Tray`. The second installation must inherit the original mode, user and certificate. The script uses the same fixture as the Debian test to compare a populated legacy database, server ID, file contents and certificate with the upgraded installation and private backup. Check the panel, service, relay and private backup automatically, then inspect tray interaction, firewall rules, scheduled tasks, mode switching and a restart manually. The hosted results below cover service restarts and tray mode switching. Operator interaction with the notification area and scheduled execution after a real reboot still need inspection.

## Rebuilt Debian package measurements

The Debian 12 compatible package tested above has a different relay from the original baseline. On the Debian 13 x64 host with four available CPUs, Node 24.22.1, kernel 6.12.107+deb13-amd64 and concurrent browser tests, [the rebuilt package](../benchmarks/bridge-debian12-compatible.json) reached the panel in 586.13 ms on its first start. The three warm restarts had medians of 510.19 ms, 117928 KiB private and 127448 KiB summed RSS. The median sampled idle CPU rounded to 0.0% of one core. These samples include the bundled Node runtime.

In [eight alternating fresh starts per package](../benchmarks/bridge-debian12-paired.json) on the same loaded host, the legacy median was 673.80 ms and the rebuilt median was 672.83 ms. Variation between runs exceeded the difference between versions. No startup improvement is established. Use the same commands as the earlier comparison, with the rebuilt archive verified against the SHA-256 above. These are panel availability measurements under variable load, separate from real voice readiness.

### Interrupted Debian installation

On 15 December 2026 the isolated `test/bridge-linux.sh` run killed the installer with SIGKILL during startup, after a real 1.0.0 process had changed SQLite and written a file. A second install refused to overwrite the incomplete upgrade. With simulated service management, operator recovery restored 0.5.4 and a subsequent upgrade succeeded. The test compared the server ID, original certificate, restored database and both sets of quarantined writes. This covers process death at one transition. Power loss, incomplete filesystem writes and Windows interruption still need separate tests.

For this specific interruption, keep the host isolated from clients. Stop the update timer, path, update service and voice service. Verify there is no remaining writer. Preserve the logs and identify the exact root-only pre-upgrade snapshot from the installer output. Verify the old version, server identity, original certificate and snapshot integrity. If the snapshot is incomplete, ambiguous or from a different installation, stop and recover from a verified manual backup.

Keep both program trees and all data. Move the candidate aside on its own filesystem, restore the verified `/opt/invid-voice.old` to `/opt/invid-voice`, quarantine the changed data directory outside the active path, then copy the snapshot's data back with ownership and permissions preserved. Restore the previous service and update units, including the absence of any previously missing units. Reload systemd and verify the old server, certificate, database and relay locally before restoring traffic or the original update settings. Reconcile quarantined writes separately. Never merge SQLite files by copying individual pages or WAL files between snapshots. The old relay has the Debian 12 compatibility limitation described above.

### Manual build checks

The owner can dispatch Release packages on develop. The default builds both archives and the installer. Each guest checks the candidate checksums and pins the 0.5.4 input. Only a tag can reach the draft job. Installation jobs have read-only repository access. Use disposable guests only.

On 15 December 2026 (Melbourne) GitHub accepted [the private package build](https://github.com/Nuklez16/invid-voice-server/actions/runs/49370316189) at b920b76. The original Windows test failed because it looked for run-mode.json in ProgramData. Both installers put it in the program directory. The first signed test also looked in the Linux location for update status. Windows keeps it at state/update.json under the program directory. Both test paths were corrected. These fixes leave the packaged product unchanged.

| File from run 49370316189 | SHA-256 |
|---|---|
| Windows ZIP | `94bfc1e5f9b006ed5df8686c3308e05499dc4b0d333f551489c6c8e45a975861` |
| Windows setup | `accb40da515dc08eece57912368814aafbbd9b21e84091b280687c59f1c34b04` |
| Debian TAR.GZ | `ded7f775a901a2473b352cd34e23292e6a57454c1a5fdff595e116f7bbdc9596` |

[ZIP installation](https://github.com/Nuklez16/invid-voice-server/actions/runs/49371643660) and [signed update](https://github.com/Nuklez16/invid-voice-server/actions/runs/49372497965) passed on Server 2022 and 2025 in service mode and Server 2025 in tray mode. The signed run used the installed 0.5.4 update.ps1 and a loopback TLS fixture. It rejected a modified ZIP, installed the intact archive, verified the server ID, stored records, certificate and private backup and exercised service restart or tray-to-service-to-tray switching. This does not exercise the setup wizard. Both Debian 12 and 13 passed the signed systemd rehearsal with the exact hosted archive, including failed startup recovery and both backup comparisons.

To repeat while the reviewed artifact is retained, dispatch with recheck_bridge enabled. Supply only previously signed fixture JSON in signed_fixture for the signed path. The input is visible to workflow readers. Never include keys, tokens or operator data. The test uses a disposable TLS certificate scoped to child Node processes. No production feed is written. For a different artifact first review the run, commit, package hashes and fixture together and update the pinned run ID.

### Parent-first stop on Debian

The service now uses `KillMode=mixed`. The launcher replaces itself with the main process, which delivers the closing notice over the child relay before stopping it. Sending SIGTERM to the entire group can kill the relay before the notice goes out. systemd retains forced cleanup of remaining processes and the existing 20 second stop timeout.

On 15 December 2026 the rebuilt Debian archive had SHA-256 `030bf2509c95b5b39f59ad265e84b62bd173473cdb2a146ddf85732f781a7b13`. Comparing regular file contents against the earlier Debian 12 compatible package found only the service unit changed. Use the Debian 12 sysroot for the C compiler as well as the Rust target linker. Using it only at link time reproduced unresolved C23 symbols in AWS-LC.

The signed fixture on both Debian 12 and 13 passed tamper rejection, failed-start rollback, upgrade, restart and data checks. Both guests reported the installed kill mode as mixed before and after restart. The separate SIGKILL installer recovery test passed on this archive. The paired browser test on Linux received the shutdown reason when signalling the main process. That browser test ran separately from the systemd guests.

### Debian archive permissions and repeatability

Earlier Linux archives inherited checkout permissions. Two builds differed in the group-write bit on app/keys even though the file contents matched. Packaging now sets numeric owner and group to root, sorts names, normalises timestamps and removes group and other write access. The installer test preserves extracted modes and rejects writable entries.

On 15 December 2026 two Linux builds from the same staged panel, Debian 12 sysroot and locked dependencies under umasks 002 and 022 produced identical SHA-256 `fc7384ad107f5191c51cfc309632e6aa469c253fe6acc008991dc463ef281b62`. The archive contained 232 directories at 0755, six executable files at 0755 and 1,302 regular files at 0644. This comparison covers these build inputs and host only.

The exact archive above passed the locally signed 0.5.4 upgrade rehearsal on Debian 12 and 13, including tampered download rejection, failed startup recovery, both backup digests, retry and restart. The separate SIGKILL installer test with simulated service management passed. The new mode check rejected the earlier group-writable archive. Type checking and all 140 server tests passed without skips. The signed fixture stayed local. No production manifest was published. Recheck any subsequently built release candidate.

### Windows failure recovery

[Run 49373349302](https://github.com/Nuklez16/invid-voice-server/actions/runs/49373349302) passed on Server 2022 and 2025 service installations and Server 2025 tray mode. Before the signed updater test, a separate disposable copy of the installer wrote a marker and threw an error just before commit. The original ZIP was left intact. The test required the expected error, restored 0.5.4 panel and relay, matching mode, account, data and certificate, and a marker exclusively in the quarantined failed-data tree. After a successful signed retry both private snapshots passed integrity, ACL and content checks. This simulates a handled installer failure. A power cut can prevent the recovery handler from running.

### Rebuilt Windows setup and candidate files

In [the initial setup rehearsal](https://github.com/Nuklez16/invid-voice-server/actions/runs/49373577789) Server 2022 returned zero from setup without reaching the expected panel version. The precise cause of that installer failure was not captured. The NSIS failure branch displayed an error but could return success. Commit e99d29c sets exit status 1 when the child installer fails. Treat the earlier setup file in the table above as superseded.

[Run 49374162697](https://github.com/Nuklez16/invid-voice-server/actions/runs/49374162697) built the replacement. The test created a staging conflict, required failure status 1 and verified that 0.5.4 still served the original data. After removing the empty conflict directory, silent setup updated the installed server. Service restart on Server 2022 and 2025 and both mode switches on Server 2025 passed. The checks included the scheduled updater account and script, TCP and UDP 9987 firewall rules, certificate, stored data and backup. They did not cover clicking through the installer screens.

The pinned recheck workflow now uses this second run. The TAR.GZ hash was unchanged. The Windows setup SHA-256 is `5b7e2d3025fe4faf11ed8d3d6097e67a7173481aa38e0b363eb4b5f4b03939e7`. The ZIP SHA-256 is `063b23af17de4e29098d68351c721a195ce8cf726629042dd3a860c86d7717a4`. Use test_setup for the wizard test or signed_fixture for the independent updater and recovery test. Run these separately.

[Run 49375427565](https://github.com/Nuklez16/invid-voice-server/actions/runs/49375427565) repeated the signed updater, forced recovery and both backup comparisons against the replacement ZIP. All three Windows guests passed, including task and firewall checks and restart or mode switching. The isolated Linux interruption test passed as well. The signed fixture was provided to the private verification workflow. Neither the signing key nor a live manifest was part of the workflow.

### Interrupted Windows directory swap

[Run 49378070935](https://github.com/Nuklez16/invid-voice-server/actions/runs/49378070935) passed on Server 2022 and 2025 in service mode and on Server 2025 in tray mode. To reproduce on disposable guests, dispatch Release packages on develop with both `recheck_bridge` and `test_setup` enabled and leave the signed fixture empty. The harness terminates a child process running a modified copy of install.ps1 immediately after renaming the old program directory. The packaged ZIP and setup executable remain unchanged.

In all three cases the original setup executable refused to proceed and retained both trees. Recovery at this exact point was manual. The test confirmed that the normal path was absent, .old contained 0.5.4 and .new contained 1.0.0. It moved the staged tree aside, restored .old, reinstated the original run mode and account, then checked panel health, relay, certificate and stored data before retrying setup. Both private backup copies passed the data and access checks. The Linux interruption test also passed.

This procedure assumes the new program has never run. If that cannot be established, preserve the live data, both program trees and the backup for reconciliation before attempting recovery. Never overwrite newer writes with a snapshot. Process termination does not cover power loss or storage failure.

### Native 1.1.0 database preflight

The read-only control command checks the 20 application tables in the same transaction as the integrity, foreign-key and identity checks. The fixture in `native/control/src/schema-11.json` comes from a fresh 1.0.0 Store. Each tuple records the column name, declared type, NOT NULL flag and primary-key position in SQLite column order. The application tables must be ordinary strict rowid tables. Unrelated operator tables are allowed. Do not repair the database by changing user_version or recreating a missing archive table.

Run `cargo build --locked --manifest-path native/Cargo.toml -p invid-control` followed by `node native/control/tests/database.mjs native/target/debug/invid-control`. The fixture checks intact databases and rejects a missing epoch table, renamed override field, missing sealed messages field and a view substituted for devices. This check cannot prove that every historical record is present, validate all constraints or authenticate the installation.

### Production bridge verification

The v1.0.0 tag resolves to a16ae0e78dfdc41bc900488e369f6c9cc902dab1. The four release assets came from [master build 49380221739](https://github.com/Nuklez16/invid-voice-server/actions/runs/49380221739). The merged Windows relay differed from the earlier candidate. Both [setup and recovery](https://github.com/Nuklez16/invid-voice-server/actions/runs/49381498637) and [signed update and rollback](https://github.com/Nuklez16/invid-voice-server/actions/runs/49381543461) passed again against the actual release packages. The signed public latest.json and stable-v1.json were identical. Both public archives matched the signed lengths and digests and the original build bytes.

The installed updater checks periodically. Updates may be disabled or held on individual installations. Check the panel version and logs before concluding an upgrade succeeded. Keep the original data and any pre-upgrade backup until server identity, channels, certificates and encrypted history have been verified.

The same database preflight now parses stored roles, overrides and thread parents using the native permission evaluator. Invalid permissions and missing thread parents block the check. The database worker can read one member's grants using `permissions::read_access` in its current transaction. Rebuild snapshots after membership, grant, override or channel changes. A grant snapshot alone must never authorise a live packet. The native session and forwarding paths still require integration with device, moderation, encryption and subscription state.
