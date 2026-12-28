# Release checklist for Invid Voice Server 1.11.0

The [release workflow](../.github/workflows/release.yml) builds one Linux archive, one Windows archive and the Windows setup executable. Its `packages` artifact includes `SHA256SUMS` for all three and `BUILD_COMMIT` for their source. The pinned toolchain builds Linux on Ubuntu 22.04 for Debian 12 and 13. The release machine uses the existing R2 credentials and Ed25519 private key in the protected release environment. The Actions workflow reads the source and packages and runs isolated checks.

## Develop checks

1. Synchronize `package.json`, the npm lock's root entries, both Rust manifests and both workspace package versions in `native/Cargo.lock`. Change `$target` in `test/windows-signed-update.ps1` to the new version too: the signed Windows rehearsal expects it. Check the regular CI results for the exact candidate commit.
2. Run `gh workflow run release.yml --ref develop` and wait for **Release packages** to succeed. Record its run ID as `build_run`.
3. Run `gh workflow run release.yml --ref develop -f candidate_run="$build_run"`. This installs the published 1.0.0 bridge, provokes a native installation failure and checks recovery, then upgrades with the unchanged candidate archive. It exercises systemd on Debian 12 and 13, Service mode on Windows Server 2022 and 2025, and Tray mode on Server 2025. Require every result before proposing a merge.
4. To rerun the bridge rehearsal independently of the native packages, dispatch on `develop` with `recheck_bridge=true`. The workflow uses the published 1.0.0 assets and their pinned checksums.

## Approved master artifact and signed rehearsal

1. After the approved merge, require regular CI to pass and dispatch Release packages on `master`. Record its run ID as `master_run`. Download `packages` into a new directory supplied as `artifacts` below. Check `BUILD_COMMIT` against the approved master commit.
2. Run the read-only preflight. It verifies the three local hashes, signing key and current public feeds against authenticated R2.

   ```sh
   node packaging/publish.ts --artifacts "$artifacts" --preflight
   ```

3. After approval, sign the package metadata locally into a new file supplied as `fixture`. The signed envelope describes the official package URLs, byte lengths and SHA-256 digests.

   ```sh
   node packaging/publish.ts --artifacts "$artifacts" --fixture "$fixture"
   jq -n --arg candidate_run "$master_run" --rawfile signed_fixture "$fixture" \
     '{candidate_run: $candidate_run, signed_fixture: $signed_fixture}' |
     gh workflow run release.yml --ref master --json
   ```

4. Require all five signed jobs. They verify the original bridge packages and candidate digests, keep the installed 1.0.0 updater intact, and use only a loopback TLS server inside the guests. They require rejection of a changed archive, preservation of the previous service after an installer failure and a successful installation of the reviewed signed bytes. Check the certificate, database, application records, private recovery copies, installed executable and service configuration. The fixture's detached signature and metadata can appear in the public Actions run. Keep the private key and release environment on the release machine.

## Approved promotion

1. Check that the approved `v1.11.0` tag points to the same `BUILD_COMMIT`. Supply the signed envelope from the successful rehearsal and the approved release notes. The publisher can update a matching incomplete GitHub draft and refuses any differing assets. It verifies the public package bytes before making `stable-v1.json` serve the new release.

   ```sh
   node packaging/publish.ts --artifacts "$artifacts" --signed "$fixture" --github --notes "$notes" --preflight
   node packaging/publish.ts --artifacts "$artifacts" --signed "$fixture" --github --notes "$notes"
   ```

2. Verify the GitHub release assets against `SHA256SUMS`. Confirm the signed public `stable-v1.json` serves the reviewed version and packages, and `latest.json` still serves the original signed 1.0.0 bridge. Record the commits, run URLs and artifact hashes alongside the release evidence.
