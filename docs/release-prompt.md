# Release prompt: Invid Voice Server

Paste this into Claude Code from `/srv/invid-voice-server` on the release machine, with `$VERSION` filled in. It is how 0.5.2 was released. Everything is built and published on this machine: GitHub Actions doesn't run on this private repo. See [Releasing](../README.md#releasing).

````markdown
# Release Invid Voice Server $VERSION

Release server $VERSION from develop. Stop and tell me if any step fails. Don't work around it. Never print the contents of release.env.

Servers on 0.5.2 or later install every published version on their own within about 6 hours. A publish reaches every live server, so the tests must pass first.

## 1. Preflight
- On develop, the working tree is clean and matches origin/develop.
- `/root/.config/invid/release.env` is mode 600 and has R2_ACCOUNT_ID, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY and INVID_SERVER_UPDATE_KEY set. Check that each is set without showing the values.
- `export PATH=/tmp/invid-v2/tools/bin:$PATH`. It holds the Rust toolchain with the Windows target. mingw-w64 and nasm come from apt.
- Read the commits since the last tag for the notes.

## 2. Bump the version (4 places, nothing else)
- package.json
- package-lock.json (2 places: the root and packages[""])
- native/Cargo.toml
- native/Cargo.lock (the invid-relay entry)

## 3. Test
- `npm run typecheck` and `npm test`: everything must pass.

## 4. Commit, merge and tag
Every commit message ends in `[skip ci]`.
- On develop, commit "Release $VERSION: <one-line summary> [skip ci]".
- On master, run `git merge --no-ff develop -m "Merge server $VERSION [skip ci]"`. Check that `git diff master develop` is empty.
- `git tag -a v$VERSION -m "Invid Voice Server $VERSION"`, then push master, develop and the tag.

## 5. Build
- Remove the old packages from dist/, then `npm run package`.
- Unpack both packages into /var/tmp and check:
  - VERSION is $VERSION;
  - the Linux package has the invid-voice-update service, timer and path units;
  - the Windows package has update.ps1 and tray/tray.ps1;
  - the relay is x86-64 ELF in the Linux package and PE32+ in the Windows package.

## 6. Notes
Write the release notes with these sections:
- which Invid Desktop versions it works with;
- **What's new**;
- **Security**: the hybrid post-quantum MLS suite comes from pinned release-candidate libraries and has **not had an independent cryptographic audit**. Server passwords and bans decide who can join, and devices are trusted on first use;
- anything not yet tried on Windows;
- **Updating**, with the install table from the README.

## 7. Publish
`npm run publish:update -- --github --notes <notes file>`. This:
- uploads both packages to voice-server/$VERSION/ on R2 and reads them back;
- signs and replaces voice-server/latest.json;
- creates the GitHub release with SHA256SUMS.

## 8. Verify
- Fetch https://updates.invid.au/voice-server/latest.json. Verify it with `readFeed(text, publicKey())` from src/updater.ts.
- Download both packages from the feed. Check each against the feed's size and sha256, and against dist/.
- With `decide()`, a server on $VERSION must answer "current", and one on the previous version must answer "install".
- `gh release download v$VERSION` and `sha256sum -c SHA256SUMS`.

## 9. Report
Give me:
- the release URL;
- what the feed serves;
- what still needs a check on a real Windows or Linux server.
````
