import { test } from "node:test";
import assert from "node:assert/strict";
import { linkSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { makeSelfSigned } from "../src/tls.ts";
import { Store } from "../src/store.ts";
import { checkData, checkVersions } from "../src/upgrade.ts";
import { tempDir } from "./helpers.ts";

test("manual and clean installations cannot skip the bridge or downgrade", () => {
  checkVersions(undefined, "1.0.0");
  checkVersions("0.5.4", "1.0.0");
  checkVersions("1.0.0", "1.1.0");
  assert.throws(() => checkVersions(undefined, "1.1.0"));
  assert.throws(() => checkVersions("0.5.4", "1.1.0"));
  assert.throws(() => checkVersions("1.1.0", "1.0.0"));
  assert.throws(() => checkVersions("", "1.0.0"));
  assert.throws(() => checkVersions("garbage", "1.0.0"));
});

test("preflight is read-only and refuses incomplete identities or linked files", async () => {
  const dir = tempDir("upgrade");
  try {
    const path = join(dir, "voice.db");
    new Store(path).close();
    const original = readFileSync(path);
    assert.throws(() => checkData(dir));
    mkdirSync(join(dir,"tls"));
    const key = join(dir,"tls","self-signed.key");
    const pair = await makeSelfSigned([]);
    writeFileSync(key, (await makeSelfSigned([])).key);
    writeFileSync(join(dir, "tls", "self-signed.crt"), pair.cert);
    assert.throws(() => checkData(dir), /do not match/);
    writeFileSync(key, pair.key);
    checkData(dir);
    assert.deepEqual(readFileSync(path), original);
    linkSync(key,join(dir,"duplicate"));
    assert.throws(() => checkData(dir),/without links/);
  } finally {
    rmSync(dir,{recursive:true,force:true});
  }
});
