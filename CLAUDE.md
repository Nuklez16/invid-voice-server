# Working on the Invid voice server

## Where and how to work

- Do the development work on this machine, in this checkout. Build, test and run here; don't hand it off to another machine or a cloud session.
- Always develop on `develop`. Commit there, or on a short-lived feature branch cut from `develop` and merged back into `develop`. (`develop` may be checked out in a release worktree under `/srv/invid-releases/`; then commit from a detached `origin/develop` and push with `git push origin HEAD:develop`.)
- Never commit to `master` directly, and never merge a feature branch straight into `master`.
- When a release is ready for production, open a pull request from `develop` into `master`. If `develop` doesn't contain `master`'s latest merge commit, merge `master` into `develop` first, so the pull request merges cleanly.
- Releasing then follows [Releasing in the README](README.md#releasing). A published server installs itself on live servers, so publish only with the owner's go-ahead.
