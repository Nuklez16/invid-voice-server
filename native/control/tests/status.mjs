// Exercise the staged server with the real Quinn fixture and a fresh issuer.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { sign } from "node:crypto";
import { createInterface } from "node:readline";
import { once } from "node:events";
import { makeDevice } from "../../../test/helpers.ts";

export async function exerciseStatus(peer, cert, login, sidebar, native = false) {
  const device = makeDevice(7);
  const grant = await login({ deviceId: device.deviceId });
  assert.equal(grant.status, 200);
  const client = spawn(peer, [], { stdio: ["pipe", "pipe", "inherit"] });
  const exited = once(client, "exit");
  const lines = createInterface({ input: client.stdout })[Symbol.asyncIterator]();
  const send = record => client.stdin.write(JSON.stringify(record) + "\n");
  const timer = setTimeout(() => client.kill(), 15000);
  async function next(matches) {
    for (;;) {
      const { done, value } = await lines.next();
      assert(!done, "peer disconnected before expected reply");
      const record = JSON.parse(value);
      if (matches(record)) return record;
    }
  }
  try {
    send({ cert, port: grant.port, ticket: grant.ticket });
    const hello = await next(r => r.event === "hello");
    const input = Buffer.from("invid-device-proof-v2\n" + JSON.stringify([device.deviceId, hello.challenge]));
    const proof = sign(null, input, device.privateKey).toString("base64url");
    send({ id: 1, op: "device.register", proof, bundle: device.bundle });
    const expectedChannels = native ? sidebar.channels.map(c => ({ ...c, audioMode: "voice", hasPassword: false })) : sidebar.channels;
    assert.deepEqual((await next(r => r.event === "channels")).channels, expectedChannels);
    assert.deepEqual((await next(r => r.event === "categories")).categories, sidebar.categories);
    assert.deepEqual((await next(r => r.event === "permissions")).permissions, sidebar.channelPermissions);
    assert.equal((await next(r => r.re === 1)).ok, true);
    const initial = await next(r => r.event === "presence");
    assert.equal(initial.members.length, 1);
    assert.equal(initial.members[0].muted, false);
    send({ id: 2, op: "voice.state", muted: true, deafened: true, away: true,
      awayMessage: " Back soon ", admin: true, channelId: "private", serverMuted: true });
    assert.equal((await next(r => r.re === 2)).ok, true);
    const state = (await next(r => r.event === "presence")).members[0];
    assert.equal(state.id, 7);
    assert.equal(state.admin, false);
    assert.equal(state.channelId, null);
    assert.equal(state.serverMuted, false);
    assert.equal(state.muted, true);
    assert.equal(state.deafened, true);
    assert.equal(state.awayMessage, "Back soon");
    send({ id: 3, op: "voice.state", away: true, awayMessage: "x".repeat(81) });
    assert.equal((await next(r => r.re === 3)).error, "invalid");
    send({ id: 4, op: "activity" });
    assert.equal((await next(r => r.re === 4)).ok, true);
    send({ id: 5, op: "voice.state", muted: true, deafened: false });
    assert.equal((await next(r => r.re === 5)).ok, true);
    assert.deepEqual((await next(r => r.event === "presence")).members[0], { ...state, deafened: false });
    client.stdin.end();
    assert.equal((await exited)[0], 0);
  } finally {
    clearTimeout(timer);
    if (client.exitCode === null) client.kill();
  }
}
