// Run from the repository root after building invid-control.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync, readFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { Store } from "../../../src/store.ts";

const dir = mkdtempSync(join(tmpdir(), "invid-check-"));
const path = join(dir, "voice.db");
function check(status) {
  const child = spawnSync(process.argv[2], ["check-database", path]);
  assert.ifError(child.error);
  assert.equal(child.status, status);
}
try {
  const program = join(dir, "program");
  const data = join(dir, "data");
  function fresh(status) {
    const child = spawnSync(process.argv[2], ["check-new-install", program, data]);
    assert.ifError(child.error);
    assert.equal(child.status, status);
  }
  fresh(0);
  assert(!existsSync(program) && !existsSync(data));
  for (const existing of [program, data, program + ".old", program + ".new"]) {
    mkdirSync(existing);
    fresh(1);
    rmSync(existing, { recursive: true });
  }
  check(1);
  assert(!existsSync(path));
  const store = new Store(path);
  store.close();
  // What the 1.0.0 bridge leaves is schema 11: without the steps after it.
  {
    const db = new DatabaseSync(path);
    db.exec(`DROP TABLE bots; ALTER TABLE messages DROP COLUMN command; DROP TABLE text_rekeys; DROP TABLE webhooks; ALTER TABLE members DROP COLUMN kind; DROP TABLE poll_votes; DROP TABLE poll_answers; DROP TABLE polls;
      DROP TABLE nicknames; DROP TABLE invite_links; DROP TABLE invite_uses; DROP TABLE invites;
      UPDATE roles SET permissions = (SELECT json_group_array(value) FROM json_each(roles.permissions) WHERE value NOT IN ('poll.create', 'watch.start', 'command.use')) WHERE id = 'everyone';
      PRAGMA user_version = 11; PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;`);
    db.close();
  }
  const before = readFileSync(path);
  function bridge(status) {
    const child = spawnSync(process.argv[2], ["check-bridge", dir, path]);
    assert.ifError(child.error);
    assert.equal(child.status, status);
  }
  bridge(1);
  mkdirSync(join(dir, "app"));
  const version = join(dir, "VERSION");
  const setPackage = version => writeFileSync(join(dir, "app", "package.json"),
    JSON.stringify({ name: "invid-voice-server", version }));
  setPackage("0.5.4");
  writeFileSync(version, "0.5.4");
  bridge(1);
  writeFileSync(version, "1.0.0\n");
  bridge(1);
  setPackage("1.0.0");
  bridge(0);
  check(0);
  assert.deepEqual(readFileSync(path), before);
  function edit(sql) {
    const db = new DatabaseSync(path);
    try { db.exec(sql); } finally { db.close(); }
  }
  // Each rejected copy still has schema version 11 and a valid server ID.
  for (const sql of [
    "DROP TABLE epoch_wraps",
    "UPDATE roles SET permissions='invalid' WHERE id='everyone'",
    "UPDATE roles SET permissions='[\"*\"]' WHERE id='everyone'",
    "UPDATE channels SET kind='thread', parent_id=NULL",
    "ALTER TABLE channel_overrides RENAME COLUMN target TO other",
    "ALTER TABLE messages DROP COLUMN sealed",
    "ALTER TABLE devices RENAME TO original_devices; CREATE VIEW devices AS SELECT * FROM original_devices"
  ]) {
    edit(sql);
    const changed = readFileSync(path);
    bridge(1);
    check(1);
    assert.deepEqual(readFileSync(path), changed);
    writeFileSync(path, before);
    bridge(0);
  }
  edit("CREATE TABLE operator_notes (note TEXT)");
  bridge(0);
  edit("PRAGMA user_version=12");
  bridge(1);
  check(1);
  edit("PRAGMA user_version=10");
  check(1);
  edit("PRAGMA user_version=11");
  edit("PRAGMA foreign_keys=OFF; INSERT INTO member_roles VALUES(404,'admin',1,'fixture')");
  check(1);
  edit("DELETE FROM member_roles");
  check(0);
  edit("DELETE FROM settings WHERE key='serverId'");
  check(1);
} finally {
  rmSync(dir, { recursive: true, force: true });
}
