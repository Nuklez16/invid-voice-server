import assert from "node:assert/strict";
import test from "node:test";
import { HOLD_MS, NativeRooms, type Participant } from "../src/nativeRooms.ts";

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

/** Runs a voice group's negotiation to confirmation for everyone in it. */
function confirm(group: NativeRooms, members: Participant[]): string {
  const generation = group.current("room", members[0].session)!.generation;
  const context = { channelId: "room", generation };
  for (const m of members) group.handle(m.session, { ...context, op: "voice.package", package: confirmation });
  if (members.length > 1) group.handle(members[0].session, { ...context, op: "voice.welcome", welcome: confirmation });
  for (const m of members) group.handle(m.session, { ...context, op: "voice.confirm", confirmation });
  assert.ok(group.current("room", members[0].session)!.ready);
  return generation;
}

test("voice keeps the previous generation for people who stay until the next is confirmed", () => {
  const grants: Array<Record<string, unknown>> = [];
  const told: Array<[string, Record<string, unknown>]> = [];
  const group = new NativeRooms((grant) => grants.push(grant as Record<string, unknown>), (session, record) => told.push([session, record]));
  const c = participant("c", 3);
  group.sync([a, b]);
  const first = confirm(group, [a, b]);
  assert.deepEqual(grants.map((g) => [g.session, g.room, g.epoch]), [["a", first, 1], ["b", first, 1]]);
  grants.length = 0;

  // Someone joins: those already talking keep the old generation; the joiner gets nothing yet.
  group.sync([a, b, c]);
  assert.equal(grants.length, 0);
  assert.ok(!told.some(([, record]) => record.event === "voice.grant" && record.expired));

  // Someone leaves while that is negotiated: their media stops at once.
  // (The joiner, who never had media, is sent a closed grant as before.)
  group.sync([a, c]);
  assert.deepEqual(grants.filter((g) => g.session !== "c").map((g) => [g.session, g.room, g.epoch]), [["b", "", 0]]);
  assert.ok(told.some(([session, record]) => session === "b" && record.event === "voice.grant" && record.expired === first));
  grants.length = 0;

  // A permission change applies to the held grant straight away.
  group.sync([{ ...a, microphone: false }, c]);
  assert.deepEqual(grants.map((g) => [g.session, g.room, g.microphone]), [["a", first, false]]);
  grants.length = 0;

  // Confirming the next generation moves the people in it over.
  const second = confirm(group, [{ ...a, microphone: false }, c]);
  assert.notEqual(second, first);
  assert.deepEqual(grants.map((g) => [g.session, g.room, g.epoch]), [["a", second, 1], ["c", second, 1]]);
  grants.length = 0;
  group.maintain(performance.now() + HOLD_MS + 1);
  assert.ok(!grants.some((g) => g.room === ""), "a confirmed member is not released later");
});

test("a held voice grant ends when the next generation is not confirmed in time", () => {
  const grants: Array<Record<string, unknown>> = [];
  const group = new NativeRooms((grant) => grants.push(grant as Record<string, unknown>), () => {});
  group.sync([a, b]);
  const first = confirm(group, [a, b]);
  grants.length = 0;
  group.sync([a, b, participant("c", 3)]);
  group.maintain(performance.now() + 1000);
  assert.equal(grants.length, 0);
  group.maintain(performance.now() + HOLD_MS + 1);
  assert.deepEqual(grants.filter((g) => g.room === "" && g.session !== "c").map((g) => g.session).sort(), ["a", "b"]);
  assert.ok(!grants.some((g) => g.room === first && g.epoch === 1));
});

test("people who move to another voice channel lose the held generation at once", () => {
  const grants: Array<Record<string, unknown>> = [];
  const group = new NativeRooms((grant) => grants.push(grant as Record<string, unknown>), () => {});
  group.sync([a, b]);
  confirm(group, [a, b]);
  grants.length = 0;
  group.sync([a, { ...b, channelId: "other" }]);
  assert.deepEqual(grants.map((g) => [g.session, g.room, g.epoch]), [["b", "", 0]]);
});
