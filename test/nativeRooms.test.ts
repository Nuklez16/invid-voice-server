import assert from "node:assert/strict";
import test from "node:test";
import { NativeRooms, type Participant } from "../src/nativeRooms.ts";

function participant(session: string, user: number): Participant {
  return { session, user, device: session, channelId: "room", sender: user, signingKey: session,
    microphone: true, screenshare: false, bitrate: 32000, frameMs: 10 };
}
const a = participant("a", 1);
const b = participant("b", 2);
const confirmation = Buffer.alloc(32).toString("base64url");

for (const scope of ["voice", "text"] as const) {
  test(scope + " rotates established groups and rejects old confirmations", () => {
    const group = new NativeRooms(() => {}, () => {}, scope);
    group.sync([a]);
    const generation = group.current("room", "a")!.generation;
    const request = { channelId: "room", generation, confirmation };
    group.handle("a", { ...request, op: scope + ".package" });
    group.handle("a", { ...request, op: scope + ".confirm" });
    assert.ok(group.current("room", "a")!.ready);
    assert.deepEqual(group.maintain(Infinity), []);
    assert.notEqual(group.current("room", "a")!.generation, generation);
    assert.equal(group.current("room", "a")!.ready, false);
    assert.throws(() => group.handle("a", { ...request, op: scope + ".confirm" }));
  });

  test(scope + " retries once before identifying a stalled member", () => {
    const group = new NativeRooms(() => {}, () => {}, scope);
    group.sync([a, b]);
    assert.deepEqual(group.maintain(Infinity), []);
    const generation = group.current("room", "a")!.generation;
    group.handle("a", { op: scope + ".package", channelId: "room", generation });
    assert.deepEqual(group.maintain(Infinity), ["b"]);
    assert.equal(group.current("room", "a")!.ready, false);
  });
}

test("a conflicting confirmation never grants a partial group", () => {
  const grants: object[] = [];
  const group = new NativeRooms(grant => grants.push(grant), () => {});
  group.sync([a, b]);
  const context = { channelId: "room", generation: group.current("room", "a")!.generation };
  group.handle("a", { ...context, op: "voice.package" });
  group.handle("b", { ...context, op: "voice.package", package: confirmation });
  group.handle("a", { ...context, op: "voice.welcome", welcome: confirmation });
  group.handle("a", { ...context, op: "voice.confirm", confirmation });
  group.sync([a, { ...b, microphone: false }]);
  assert.throws(() => group.handle("b", { ...context, op: "voice.confirm", confirmation: Buffer.alloc(32, 1).toString("base64url") }));
  assert.throws(() => group.handle("b", { ...context, op: "voice.confirm", confirmation }));
  assert.deepEqual(grants, []);
  assert.deepEqual(group.maintain(Infinity), []);
  assert.notEqual(group.current("room", "a")!.generation, context.generation);
});

test("failed text negotiation expires the complete generation without affecting other channels", () => {
  const events: Array<[string, Record<string, unknown>]> = [];
  const group = new NativeRooms(() => {}, (session, record) => events.push([session, record]), "text");
  const members = [a, b, participant("c", 3)];
  group.sync(members);
  group.maintain(Infinity);
  const generation = group.current("room", "a")!.generation;
  group.handle("a", { op: "text.package", channelId: "room", generation });
  assert.deepEqual(group.maintain(Infinity), ["b", "c"]);
  group.failText();
  for (const { session } of members) {
    assert.equal(group.current("room", session), undefined);
    assert.deepEqual(events.filter(([id, e]) => id === session && e.generation === generation)
      .map(([, e]) => e.event), ["text.roster", "text.failed", "text.expired"]);
  }
  group.sync(members);
  assert.notEqual(group.current("room", "a")!.generation, generation);
  assert.throws(() => group.handle("a", { op: "text.package", channelId: "room", generation }));
});

for (const scope of ["voice", "text"] as const) {
  test(scope + " lets only the leader name a member whose key package failed", () => {
    const rejected: string[][] = [];
    const group = new NativeRooms(() => {}, () => {}, scope, (channel, offender, leader) => rejected.push([channel, offender, leader]));
    group.sync([a, b]);
    const context = { channelId: "room", generation: group.current("room", "a")!.generation };
    // Not before every package is in, and never from anyone but the leader.
    assert.throws(() => group.handle("a", { ...context, op: scope + ".reject", device: "b" }));
    group.handle("a", { ...context, op: scope + ".package" });
    group.handle("b", { ...context, op: scope + ".package", package: confirmation });
    assert.throws(() => group.handle("b", { ...context, op: scope + ".reject", device: "a" }));
    assert.throws(() => group.handle("a", { ...context, op: scope + ".reject", device: "nobody" }));
    assert.deepEqual(rejected, []);
    group.handle("a", { ...context, op: scope + ".reject", device: "b" });
    assert.deepEqual(rejected, [["room", "b", "a"]]);
    // The generation is spoiled: nothing more is accepted for it.
    assert.throws(() => group.handle("a", { ...context, op: scope + ".welcome", welcome: confirmation }));
  });
}

test("members of a group that failed confirmation are reported as unattributed", () => {
  const group = new NativeRooms(() => {}, () => {});
  group.sync([a, b]);
  const context = { channelId: "room", generation: group.current("room", "a")!.generation };
  group.handle("a", { ...context, op: "voice.package" });
  group.handle("b", { ...context, op: "voice.package", package: confirmation });
  group.handle("a", { ...context, op: "voice.welcome", welcome: confirmation });
  group.handle("a", { ...context, op: "voice.confirm", confirmation });
  assert.throws(() => group.handle("b", { ...context, op: "voice.confirm", confirmation: Buffer.alloc(32, 1).toString("base64url") }));
  const first = new Set<string>();
  assert.deepEqual(group.maintain(Infinity, first), []);
  assert.equal(first.size, 0);
  // The retry fails the same way: everyone is released, and none is blamed.
  const retry = { channelId: "room", generation: group.current("room", "a")!.generation };
  group.handle("a", { ...retry, op: "voice.package" });
  group.handle("b", { ...retry, op: "voice.package", package: confirmation });
  group.handle("a", { ...retry, op: "voice.welcome", welcome: confirmation });
  group.handle("a", { ...retry, op: "voice.confirm", confirmation });
  assert.throws(() => group.handle("b", { ...retry, op: "voice.confirm", confirmation: Buffer.alloc(32, 1).toString("base64url") }));
  const unattributed = new Set<string>();
  assert.deepEqual(group.maintain(Infinity, unattributed), ["a", "b"]);
  assert.deepEqual([...unattributed], ["a", "b"]);
});

test("a member that stalls a retry is attributable", () => {
  const group = new NativeRooms(() => {}, () => {});
  group.sync([a, b]);
  group.maintain(Infinity);
  const generation = group.current("room", "a")!.generation;
  group.handle("a", { channelId: "room", generation, op: "voice.package" });
  const unattributed = new Set<string>();
  assert.deepEqual(group.maintain(Infinity, unattributed), ["b"]);
  assert.equal(unattributed.size, 0);
});
