import assert from "node:assert/strict";
import { randomBytes, scryptSync } from "node:crypto";
import { test } from "node:test";
import { Attempts, can, checkPassword, checkPasswordAsync, hashPassword, PANEL_PASSWORD_COST, PassError, PassKeys, verifyPass } from "../src/auth.ts";
import { silenceLogs } from "../src/log.ts";
import { makeIssuer } from "./helpers.ts";

silenceLogs(true);
const SERVER = "srv_testtesttesttesttest";

test("a voice pass from Invid names the person", async () => {
  const issuer = makeIssuer();
  const keys = new PassKeys(issuer.keysFile);
  const identity = await verifyPass(issuer.pass(SERVER, { id: 7, name: "NuKleZ", avatar: "https://invid.au/uploads/avatars/7.png" }), SERVER, keys);
  assert.deepEqual(identity, { id: 7, username: "NuKleZ", avatar: "https://invid.au/uploads/avatars/7.png" });
  // A picture that is not an https address is dropped, not trusted.
  const plain = await verifyPass(issuer.pass(SERVER, { id: 7, name: "NuKleZ", avatar: "javascript:alert(1)" }), SERVER, keys);
  assert.equal(plain.avatar, null);
});

test("a pass is refused when it is forged, misaddressed, expired or reused", async () => {
  const issuer = makeIssuer();
  const stranger = makeIssuer();
  const keys = new PassKeys(issuer.keysFile);
  const user = { id: 7, name: "NuKleZ" };
  const now = Math.floor(Date.now() / 1000);
  const refused = async (pass: unknown, why: RegExp) => {
    await assert.rejects(verifyPass(pass, SERVER, keys), (error) => error instanceof PassError && why.test(error.message));
  };

  await refused(stranger.pass(SERVER, user), /does not know/);
  await refused(issuer.pass("srv_anotherserver0000000", user), /different server/);
  await refused(issuer.pass(SERVER, user, { exp: now - 120 }), /expired/);
  await refused(issuer.pass(SERVER, user, { iat: now + 600 }), /not valid yet/);
  await refused(issuer.pass(SERVER, user, { iss: "https://evil.example" }), /not issued by Invid/);
  await refused(issuer.pass(SERVER, user, { sub: "0" }), /names no account/);
  await refused(issuer.pass(SERVER, user, { name: "" }), /names no account/);
  await refused(undefined, /missing/);
  await refused("a.b", /malformed/);

  // The body swapped under a real signature.
  const [head, , signature] = issuer.pass(SERVER, user).split(".");
  const forged = Buffer.from(JSON.stringify({ iss: "https://invid.au", aud: SERVER, sub: "1", name: "admin", iat: now, exp: now + 60, jti: "x" })).toString("base64url");
  await refused(`${head}.${forged}.${signature}`, /signature is wrong/);
  // "alg: none" and friends.
  const none = Buffer.from(JSON.stringify({ alg: "none", kid: "x" })).toString("base64url");
  await refused(`${none}.${forged}.`, /unsupported signature/);

  const once = issuer.pass(SERVER, user);
  await verifyPass(once, SERVER, keys);
  await refused(once, /already used/);
});

test("passwords hash and check; permissions and attempt limits hold", () => {
  const stored = hashPassword("correct horse");
  assert.ok(stored.startsWith("scrypt$"));
  assert.equal(checkPassword("correct horse", stored), true);
  assert.equal(checkPassword("wrong", stored), false);
  assert.equal(checkPassword(undefined, stored), false);
  assert.equal(checkPassword("anything", ""), false);

  assert.equal(can(["*"], "member.ban"), true);
  assert.equal(can(["member.kick"], "member.kick"), true);
  assert.equal(can(["member.kick"], "member.ban"), false);
  assert.equal(can([], "channel.manage"), false);

  const attempts = new Attempts(3, 1000);
  for (let index = 0; index < 3; index += 1) attempts.fail("1.2.3.4", 100);
  assert.equal(attempts.blocked("1.2.3.4", 200), true);
  assert.equal(attempts.blocked("5.6.7.8", 200), false);
  assert.equal(attempts.blocked("1.2.3.4", 2000), false);
});

test("panel passwords use scrypt N=2^17; older hashes verify by the parameters they were made with", async () => {
  const panel = hashPassword("a long password", PANEL_PASSWORD_COST);
  assert.match(panel, /^scrypt\$N=131072,r=8,p=1\$[\w-]{22}\$[\w-]{43}$/);
  assert.equal(await checkPasswordAsync("a long password", panel), true);
  assert.equal(await checkPasswordAsync("a long passworD", panel), false);
  assert.match(hashPassword("server"), /^scrypt\$N=16384,r=8,p=1\$/, "the server password, checked on every connect, stays cheaper");

  // A hash from before the parameters were stored: Node's defaults.
  const salt = randomBytes(16);
  const legacy = `scrypt$${salt.toString("base64url")}$${scryptSync("old password", salt, 32).toString("base64url")}`;
  assert.equal(checkPassword("old password", legacy), true);
  assert.equal(await checkPasswordAsync("old password", legacy), true);
  assert.equal(checkPassword("other", legacy), false);
  // A stored hash cannot ask for an absurd cost, or a malformed one.
  assert.equal(checkPassword("x", `scrypt$N=4194304,r=8,p=1$${salt.toString("base64url")}$AAAA`), false);
  assert.equal(checkPassword("x", `scrypt$N=1000,r=8,p=1$${salt.toString("base64url")}$AAAA`), false);
  assert.equal(await checkPasswordAsync("x", "scrypt$$"), false);
});
