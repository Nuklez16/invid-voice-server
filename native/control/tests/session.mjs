// Use the real desktop core with disposable credentials. Run the published
// server only in a private Linux network namespace with loopback enabled.
import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { request } from "node:https";
import { once } from "node:events";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir, networkInterfaces } from "node:os";
import { join, dirname } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { seedSidebar } from "./sidebar.mjs";
import { exerciseStatus } from "./status.mjs";
import { Store } from "../../../src/store.ts";
import { hashPassword } from "../../../src/auth.ts";
import { makeSelfSigned } from "../../../src/tls.ts";
import { makeIssuer } from "../../../test/helpers.ts";

const [, , probe, mode, program] = process.argv;
const legacy = mode === "--legacy";
assert(legacy || mode === "--native");
if (legacy) {
  assert.deepEqual(Object.keys(networkInterfaces()), ["lo"]);
  assert.equal(readFileSync(join(program, "VERSION"), "utf8").trim(), "1.0.0");
}
const dir = mkdtempSync(join(tmpdir(), "invid-login-"));
const issuer = makeIssuer();
let child;
try {
  const db = join(dir, "voice.db");
  const store = new Store(db);
  const server = store.serverId;
  const password = "temporary fixture";
  store.setSetting("serverPassword", hashPassword(password));
  store.touchMember(8, "Removed", null);
  store.ban(8, "Removed", "Test", "Fixture");
  store.setSetting("maxUsers", "1");
  const sidebar = seedSidebar(store);
  store.close();
  const before = readFileSync(db);
  const pair = await makeSelfSigned(["127.0.0.1"]);
  const pin = new X509Certificate(pair.cert).fingerprint256;
  const cert = join(dir, "tls/self-signed.crt");
  const key = join(dir, "tls/self-signed.key");
  mkdirSync(join(dir, "tls"));
  writeFileSync(cert, pair.cert);
  writeFileSync(key, pair.key, { mode: 0o600 });
  let port = 9987;
  async function start() {
    child = legacy ? spawn(join(program, "invid-voice"), [], {
      env: { ...process.env, INVID_VOICE_DATA: dir, INVID_VOICE_KEYS: issuer.keysFile },
      stdio: "ignore",
    }) : spawn(program, ["serve-staged-admission", db, cert, key, issuer.keysFile],
      { stdio: ["ignore", "pipe", "inherit"] });
    if (!legacy) {
      const [line] = await once(child.stdout, "data", { signal: AbortSignal.timeout(10000) });
      assert.match(String(line), /^127\.0\.0\.1:\d+\n$/);
      port = Number(String(line).split(":")[1]);
    }
  }
  async function restart() {
    const exited = once(child, "exit");
    child.kill();
    await exited;
    await start();
  }
  await start();
  const pass = () => issuer.pass(server, { id: 7, name: "Sam" });
  function check(extra) {
    return execFileSync(probe, { input: JSON.stringify({server, port, password, pin,
      account: 7, pass: pass(), sidebar, ...extra}), timeout: 20000, encoding: "utf8" }).trim();
  }
  if (probe !== "-") {
    for (let i = 0; i < 100 && check({password: null}) === "Discovery"; i++) await sleep(100);
    assert.equal(check({password: null}), "PasswordRequired");
    assert.equal(check({password:"incorrect"}), "WrongPassword");
    assert.equal(check({server:"other"}), "Discovery");
    assert.equal(check({pin:"00".repeat(32)}), "Discovery");
    assert.equal(check({account: 9}), "Identity");
    const signed = pass();
    assert.equal(check({pass:signed}), "Hello");
    assert.equal(check({pass:signed}), "BadPass");
    if (process.env.INVID_TEST_PROTECTED === "1") {
      if (!legacy) {
        // Reject the second write. Even the member row must be absent.
        const setup = new DatabaseSync(db);
        setup.exec("CREATE TRIGGER abort_test BEFORE INSERT ON devices BEGIN SELECT RAISE(ABORT,'fixture'); END");
        setup.close();
        await restart();
        assert.equal(check({protected: []}), "Registration");
        const rollback = new DatabaseSync(db);
        assert.equal(rollback.prepare("SELECT count(*) AS n FROM members WHERE id=7").get().n, 0);
        rollback.exec("DROP TRIGGER abort_test");
        rollback.close();
        await restart();
      }
      if (legacy) {
        assert.equal(check({protected: [pass()]}), "Hello");
      } else {
        const watcher = spawn(probe, [], {stdio:["pipe","pipe","inherit"]});
        const exit = once(watcher, "exit");
        const signal = AbortSignal.timeout(20000);
        try {
          const output = watcher.stdout.iterator({destroyOnReturn:false});
          watcher.stdin.end(JSON.stringify({server,port,password,pin,account:7,sidebar,
            pass:pass(),protected:[pass()],observe:true}));
          const line = async () => {
            const result = await Promise.race([output.next(), sleep(20000, null, {signal,ref:false})]);
            assert(result && !result.done);
            return String(result.value).trim();
          };
          assert.equal(await line(), "Watching");
          assert.equal(check({protected: [],secondary:true}),"Hello");
          assert.equal(await line(),"Detached");
          // A registered connection must remain open until the policy changes.
          await sleep(1500);
          assert.equal(watcher.exitCode,null);
          const writer = new DatabaseSync(db);
          writer.prepare("INSERT OR REPLACE INTO settings (key,value) VALUES('serverName',?)").run("Changed");
          writer.close();
          assert.equal(await line(), "Hello");
          assert.equal((await exit)[0],0);
        } finally {
          if (watcher.exitCode===null) watcher.kill();
        }
        assert.equal(check({}), "Unavailable");
        await restart();
      }
      // With no device for that account a new one is made; the pass is
      // another account's, so the account check refuses it.
      assert.equal(check({protected: [], account: 9}), "Identity");
      assert.equal(check({protected: []}), "Registration");
    }
  }
  if (!legacy) {
    const login = (extra = {}, type = "application/json") => new Promise((resolve, reject) => {
      const req = request({ host: "127.0.0.1", port, path: "/api/session", method: "POST",
        ca: pair.cert, agent: false, minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768",
        headers: { "Content-Type": type }, signal: AbortSignal.timeout(8000) }, res => {
        let body = "";
        res.on("data", chunk => { body += chunk; });
        res.on("error", reject);
        res.on("end", () => resolve({status: res.statusCode, ...JSON.parse(body)}));
      }).on("error", reject);
      req.end(JSON.stringify({pass: pass(), protocol: 2, deviceId: Buffer.alloc(16, 7).toString("base64url"), password, ...extra}));
    });
    const signed = pass();
    assert.equal((await login({}, "text/plain")).status, 415);
    assert.equal((await login({padding: "x".repeat(65536)})).status, 413);
    assert.equal((await login({protocol: 1, pass:signed})).status, 409);
    assert.equal((await login({pass:signed, deviceId:"bad"})).status, 400);
    assert.equal((await login({pass:issuer.pass(server, {id:8, name:"Removed"})})).error, "banned");
    const grant = await login({pass:signed});
    assert.equal(grant.status, 200);
    assert.equal(grant.protocol, 2);
    assert.equal(grant.port, port);
    assert.match(grant.ticket, /^[a-f0-9]{64}$/);
    assert.match(grant.token, /^[a-zA-Z0-9_-]{43}$/);
    assert.equal((await login({pass:signed})).error, "bad_pass");
    assert.equal((await login({pass:issuer.pass(server,{id:9,name:"Full"})})).error, "full");
    if (process.env.INVID_TEST_PROTECTED !== "1") assert.deepEqual(readFileSync(db),before);
    else {
      const saved = new DatabaseSync(db,{readOnly:true});
      assert.equal(saved.prepare("SELECT username FROM members WHERE id=7").get().username, "Sam");
      assert.equal(saved.prepare("SELECT count(*) AS n FROM devices WHERE user_id=7").get().n, 2);
      assert.equal(saved.prepare("SELECT count(*) AS n FROM bans WHERE member_id=8").get().n, 1);
      assert.deepEqual(saved.prepare("PRAGMA foreign_key_check").all(), []);
      saved.close();
    }
    if (process.argv[5]) await exerciseStatus(process.argv[5], pair.cert, login, sidebar, !legacy);
    const external = new DatabaseSync(db);
    external.exec("PRAGMA busy_timeout=5000");
    external.prepare("UPDATE settings SET value=? WHERE key='serverPassword'").run(hashPassword("changed"));
    external.close();
    assert.equal((await login()).error, "unavailable");
  }
  console.log("Desktop to server session checks passed");
} finally {
  if (child?.pid && child.exitCode === null && child.signalCode === null) {
    child.kill();
    await once(child, "exit");
  }
  for (const path of [dir, dirname(issuer.keysFile)]) rmSync(path, { recursive:true,force:true });
}
