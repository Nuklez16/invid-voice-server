// Run from the repository root after building invid-control.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { Store, SCHEMA } from "../../../src/store.ts";

const dir = mkdtempSync(join(tmpdir(), "invid-check-"));
const path = join(dir, "voice.db");
function check(status) {
  const child = spawnSync(process.argv[2], ["check-database", path]);
  assert.ifError(child.error);
  assert.equal(child.status, status);
}
try {
  check(1);
  assert(!existsSync(path));
  const store = new Store(path);
  store.close();
  const before = readFileSync(path);
  check(0);
  assert.deepEqual(readFileSync(path), before);
  function edit(sql) {
    const db = new DatabaseSync(path);
    try { db.exec(sql); } finally { db.close(); }
  }
  edit("PRAGMA user_version=12");
  check(1);
  edit("PRAGMA user_version=10");
  check(1);
  edit("PRAGMA user_version=" + SCHEMA.length);
  edit("PRAGMA foreign_keys=OFF; INSERT INTO member_roles VALUES(404,'admin',1,'fixture')");
  check(1);
  edit("DELETE FROM member_roles");
  check(0);
  edit("DELETE FROM settings WHERE key='serverId'");
  check(1);
} finally {
  rmSync(dir, { recursive: true, force: true });
}
