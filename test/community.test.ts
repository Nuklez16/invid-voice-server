// Roles and channel permissions, several devices, read markers and mentions,
// pins, threads, slow mode and anti-spam, and history paging
// (docs/design/community.md).

import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { readdirSync, readFileSync, rmSync } from "node:fs";
import { join as joinPath } from "node:path";
import { Readable } from "node:stream";
import { mock, test } from "node:test";
import { ADMIN_BURST, Hub, MEMBER_PAGE, PANEL, Refusal, SESSION_GRACE_MS, THREAD_IDLE_MS, type Connection, type Socket } from "../src/hub.ts";
import { silenceLogs } from "../src/log.ts";
import { channelPermissions, CHANNEL_KEYS, type Override } from "../src/permissions.ts";
import { SCHEMA, Store } from "../src/store.ts";
import { makeCommit, makeDevice, makeSealed, tempDir, type TestDevice } from "./helpers.ts";

silenceLogs(true);

type Frame = Record<string, any>;

function setup(filesDir?: string) {
  const store = new Store(":memory:");
  const hub = new Hub(store, "test", filesDir);
  hub.voiceChanged("running");
  // Most tests make more channel changes than a person may at once; the rate limit has its own test.
  hub.adminBurst = Number.POSITIVE_INFINITY;
  const devices = new Map<number, TestDevice>();
  /** Connects someone from their usual device, or from `device` (a second computer), or without registering one. */
  const join = (id: number, username: string, options: { device?: TestDevice | false } = {}) => {
    const frames: Frame[] = [];
    const closed: number[] = [];
    const socket: Socket = { send: (data) => frames.push(JSON.parse(data)), close: (code) => closed.push(code ?? 1000) };
    const { token } = hub.createSession({ id, username, avatar: null }, undefined);
    const connection = hub.attach(token, socket) as Connection;
    assert.ok(connection, `${username} attached`);
    const device = options.device || devices.get(id) || makeDevice(id);
    if (!options.device) devices.set(id, device);
    const ask = (request: Frame) => hub.handle(connection, request) as Promise<Frame>;
    let registered: Promise<unknown> = Promise.resolve();
    if (options.device !== false) registered = ask({ op: "device.register", bundle: device.bundle });
    const events = (name: string) => frames.filter((frame) => frame.event === name);
    /** Sends a sealed message; a channel with no text epoch gets one for this device. */
    const say = async (channelId: string, extra: Frame = {}) => {
      if (store.latestEpoch(channelId) === 0) await ask({ op: "e2ee.commit", commit: makeCommit(device, "text", channelId, 1, [device.deviceId]) });
      return (await ask({ op: "text.send", channelId, sealed: makeSealed(device, store.latestEpoch(channelId)), ...extra })).message as Frame;
    };
    return { connection, frames, closed, events, token, ask, device, say, registered };
  };
  const refused = (work: Promise<unknown> | (() => unknown), code: string) => {
    const promise = typeof work === "function" ? Promise.resolve().then(work) : work;
    return assert.rejects(promise, (error) => error instanceof Refusal && error.code === code, `expected ${code}`);
  };
  const role = (name: string, permissions: string[], extra: Frame = {}) => hub.createRole(PANEL, { name, permissions, ...extra });
  return { store, hub, join, refused, role };
}

const ids = (list: Frame[]) => list.map((item) => item.id);

// 1. Permissions and roles

test("permission resolution follows Discord's order", () => {
  const ov = (target: string, allow: string[], deny: string[]): Override => ({ channelId: "c", target, allow, deny });
  const cases: { name: string; server: string[]; everyone?: Override; roles?: Override[]; expect: string[] }[] = [
    { name: "* stops everything", server: ["*"], everyone: ov("everyone", [], ["channel.view"]), roles: [ov("r", [], ["text.send"])], expect: ["*"] },
    { name: "no overrides: channel keys of the server permissions", server: ["channel.view", "text.send", "member.kick"], expect: ["channel.view", "text.send"] },
    { name: "everyone deny", server: ["channel.view", "text.send"], everyone: ov("everyone", [], ["channel.view"]), expect: ["text.send"] },
    { name: "everyone allow adds", server: ["channel.view"], everyone: ov("everyone", ["text.manage"], []), expect: ["channel.view", "text.manage"] },
    { name: "a role allow beats the everyone deny", server: ["text.send"], everyone: ov("everyone", [], ["channel.view"]), roles: [ov("staff", ["channel.view"], [])], expect: ["channel.view", "text.send"] },
    { name: "a role deny beats the everyone allow", server: ["channel.view"], everyone: ov("everyone", ["text.send"], []), roles: [ov("muted", [], ["text.send"])], expect: ["channel.view"] },
    { name: "roles together: the union of allows wins over the union of denies", server: ["channel.view", "text.send"], roles: [ov("a", [], ["text.send"]), ov("b", ["text.send"], [])], expect: ["channel.view", "text.send"] },
    { name: "role denies remove what server permissions gave", server: ["channel.view", "voice.speak"], roles: [ov("a", [], ["voice.speak"]), ov("b", [], [])], expect: ["channel.view"] },
    { name: "the result is in key order", server: ["thread.create", "channel.view"], expect: ["channel.view", "thread.create"] },
  ];
  for (const { name, server, everyone, roles, expect } of cases) {
    assert.deepEqual(channelPermissions(server, everyone, roles ?? []), expect, name);
  }
});

test("roles: created, edited, reordered and deleted within rank; members given roles below their own", async () => {
  const { store, hub, join, refused, role } = setup();
  const mod = role("Mod", ["role.manage", "member.kick", "member.mute", "text.manage"], { colour: "#AA00FF", mentionable: true, hoist: true });
  const helper = role("Helper", ["text.send"]);
  // New roles go in at the bottom: helper (newest) is below mod.
  assert.deepEqual(store.roles().map((item) => item.id), ["everyone", helper.id, mod.id, "admin"]);
  assert.equal(mod.colour, "#aa00ff");
  store.touchMember(1, "ana", null);
  hub.setMemberRoles(PANEL, 1, [mod.id]);
  const ana = join(1, "ana");
  const ben = join(2, "ben");
  const cy = join(3, "cy");
  hub.setMemberRoles(PANEL, 3, [mod.id]);

  const hello = ana.events("hello")[0];
  assert.deepEqual(hello.roles.map((item: Frame) => item.id), ["everyone", helper.id, mod.id, "admin"]);
  assert.deepEqual(hello.me.roles, [mod.id]);
  assert.ok(hello.me.permissions.includes("role.manage"));
  // Presence goes out once at the end of the turn.
  await Promise.resolve();
  assert.deepEqual(ana.events("presence").at(-1)!.members.find((member: Frame) => member.id === 3).roles, [mod.id]);

  // Below her own role she may do as she likes.
  const { role: made } = await ana.ask({ op: "role.create", name: "Raider", permissions: ["text.send"], colour: "#112233" });
  assert.equal(ben.events("roles").at(-1)!.roles.length, 5);
  await ana.ask({ op: "role.update", roleId: made.id, name: "Raiders", permissions: ["text.send", "member.kick"] });
  await ana.ask({ op: "member.roles", userId: 2, roleIds: [helper.id, made.id] });
  assert.deepEqual(ben.events("me").at(-1)!.me.roles.sort(), [helper.id, made.id].sort());
  await ana.ask({ op: "role.reorder", roleIds: [made.id, helper.id, mod.id] });
  assert.deepEqual(store.roles().map((item) => item.id), ["everyone", made.id, helper.id, mod.id, "admin"]);

  // Not at or above it, not permissions she lacks, not people as high as her.
  await refused(ana.ask({ op: "role.update", roleId: mod.id, name: "Boss" }), "forbidden");
  await refused(ana.ask({ op: "role.update", roleId: "admin", name: "Owner" }), "forbidden");
  await refused(ana.ask({ op: "role.create", name: "Banner", permissions: ["member.ban"] }), "forbidden");
  await refused(ana.ask({ op: "role.update", roleId: helper.id, permissions: ["member.ban"] }), "forbidden");
  await refused(ana.ask({ op: "role.create", name: "Odd", permissions: ["no.such"] }), "invalid");
  await refused(ana.ask({ op: "member.roles", userId: 2, roleIds: [mod.id] }), "forbidden");
  await refused(ana.ask({ op: "member.roles", userId: 3, roleIds: [] }), "forbidden");
  await refused(ana.ask({ op: "member.roles", userId: 1, roleIds: [mod.id, helper.id] }), "forbidden");
  await refused(ana.ask({ op: "member.roles", userId: 2, roleIds: ["everyone"] }), "invalid");
  await refused(ana.ask({ op: "member.admin", userId: 2, admin: true }), "forbidden");
  await refused(ana.ask({ op: "role.reorder", roleIds: [mod.id, made.id, helper.id] }), "forbidden");
  await refused(ana.ask({ op: "role.reorder", roleIds: [made.id] }), "invalid");
  await refused(ana.ask({ op: "member.kick", userId: 3 }), "forbidden");
  await refused(ana.ask({ op: "role.delete", roleId: mod.id }), "forbidden");
  await refused(ben.ask({ op: "role.create", name: "Nope" }), "forbidden");

  // The everyone and Admin roles stay.
  await refused(hub.handle(cy.connection, { op: "role.delete", roleId: "everyone" }), "invalid");
  await refused(() => hub.deleteRole(PANEL, "everyone"), "invalid");
  await refused(() => hub.deleteRole(PANEL, "admin"), "invalid");
  await refused(() => hub.updateRole(PANEL, "everyone", { name: "all" }), "invalid");
  await refused(() => hub.updateRole(PANEL, "admin", { permissions: [] }), "invalid");

  // An Admin is exempt.
  store.grantRole(3, "admin", "test");
  await cy.ask({ op: "role.update", roleId: mod.id, name: "Moderator" });
  await cy.ask({ op: "member.kick", userId: 1 });
  assert.equal(ana.closed.at(-1), 4002);

  // A deleted role leaves its holders and channel overrides.
  hub.setOverride(PANEL, store.channels()[0].id, made.id, ["text.manage"], []);
  await cy.ask({ op: "role.delete", roleId: made.id });
  assert.deepEqual(store.memberRoles(2), [helper.id]);
  assert.deepEqual(store.overrides(), []);
  assert.deepEqual(store.auditLog().map((entry) => entry.action).filter((action) => action.startsWith("role.")).reverse().slice(0, 3), ["role.create", "role.create", "role.create"]);
});

test("permissions old servers used read as the new keys, and admins keep Admin", () => {
  const dir = tempDir("migrate");
  const file = joinPath(dir, "voice.db");
  try {
    let store = new Store(file);
    store.touchMember(1, "ana", null);
    store.grantRole(1, "admin", "key");
    store.close();
    const db = new DatabaseSync(file);
    db.exec(`INSERT INTO roles (id, name, permissions, position) VALUES ('mods', 'Mods', '["message.moderate","role.grant","file.manage"]', 1)`);
    db.close();
    store = new Store(file);
    assert.deepEqual(store.role("mods")!.permissions, ["text.manage", "role.manage"]);
    assert.deepEqual(store.permissions(1), ["*"]);
    assert.equal(store.member(1)!.admin, true);
    assert.deepEqual(store.roles().map((role) => [role.id, role.position]), [["everyone", 0], ["mods", 1], ["admin", 2]]);
    assert.ok(store.permissions(2).includes("channel.view"), "everyone's defaults");
    store.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a channel someone can't view does not exist for them: list, history, typing, messages, reactions, files, keys", async () => {
  const dir = tempDir("hidden");
  try {
    const { store, hub, join, refused, role } = setup(dir);
    const staff = role("Staff", []);
    const secret = hub.createChannel(PANEL, { name: "staff", kind: "text" });
    hub.setOverride(PANEL, secret.id, "everyone", [], ["channel.view"]);
    hub.setOverride(PANEL, secret.id, staff.id, ["channel.view"], []);
    store.touchMember(1, "ana", null);
    hub.setMemberRoles(PANEL, 1, [staff.id]);
    const ana = join(1, "ana");
    const ben = join(2, "ben");
    await ana.registered;
    await ben.registered;

    assert.ok(ids(ana.events("hello")[0].channels).includes(secret.id));
    assert.ok(!ids(ben.events("hello")[0].channels).includes(secret.id));
    assert.ok(ana.events("hello")[0].channelPermissions[secret.id].includes("channel.view"));
    assert.equal(ben.events("hello")[0].channelPermissions[secret.id], undefined);
    assert.deepEqual(ana.events("hello")[0].overrides.map((item: Frame) => item.target).sort(), ["everyone", staff.id].sort());
    assert.deepEqual(ben.events("hello")[0].overrides, []);

    const message = await ana.say(secret.id);
    await ana.ask({ op: "typing", channelId: secret.id });
    await ana.ask({ op: "reaction.add", messageId: message.id, emoji: "👍" });
    await hub.addFile(ana.connection, secret.id, "plan.txt", 4, Readable.from([Buffer.from("plan")]));
    for (const name of ["message", "typing", "message.updated", "files"]) assert.equal(ben.events(name).length, 0, name);
    await refused(ben.ask({ op: "text.history", channelId: secret.id }), "not_found");
    await refused(ben.ask({ op: "files.list", channelId: secret.id }), "not_found");
    await refused(ben.ask({ op: "typing", channelId: secret.id }), "not_found");
    await refused(ben.ask({ op: "reaction.add", messageId: message.id, emoji: "👍" }), "not_found");
    await refused(ben.ask({ op: "text.delete", messageId: message.id }), "not_found");
    await refused(ben.ask({ op: "e2ee.keys", channelId: secret.id }), "not_found");
    await refused(ben.ask({ op: "pins.list", channelId: secret.id }), "not_found");
    await refused(ben.ask({ op: "read.mark", channelId: secret.id, messageId: message.id }), "not_found");
    const file = store.files(secret.id)[0];
    await refused(() => hub.openFile(file.id, ben.connection), "not_found");
    const opened = hub.openFile(file.id, ana.connection);
    let read = "";
    for await (const chunk of opened.stream) read += chunk;
    assert.equal(read, "plan");

    // Keys only go to people who can view it.
    await refused(ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", secret.id, 2, [ana.device.deviceId, ben.device.deviceId]) }), "invalid");

    // Ben is given the role: the channel appears for him, and its text is rekeyed to include him.
    hub.setMemberRoles(PANEL, 2, [staff.id]);
    assert.ok(ids(ben.events("channels").at(-1)!.channels).includes(secret.id));
    assert.ok(ben.events("permissions").at(-1)!.permissions[secret.id].includes("channel.view"));
    assert.deepEqual(ana.events("e2ee.rekey").at(-1), { event: "e2ee.rekey", scope: "text", channelId: secret.id, epoch: 2, devices: [ana.device.deviceId, ben.device.deviceId] });
    await ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", secret.id, 2, [ana.device.deviceId, ben.device.deviceId]) });

    // Taken away again: gone from his list, and a rekey leaves him out. Channels without text keys need none.
    hub.setMemberRoles(PANEL, 2, []);
    assert.ok(!ids(ben.events("channels").at(-1)!.channels).includes(secret.id));
    assert.deepEqual(ana.events("e2ee.rekey").at(-1)!.devices, [ana.device.deviceId]);
    assert.equal(ana.events("e2ee.rekey").at(-1)!.epoch, 3);
    assert.ok(!ana.events("e2ee.rekey").some((frame) => frame.channelId !== secret.id));
    // The override changing has the same effect.
    hub.setOverride(PANEL, secret.id, "everyone", [], []);
    assert.ok(ids(ben.events("channels").at(-1)!.channels).includes(secret.id));
    assert.deepEqual(ana.events("overrides").at(-1), { event: "overrides", channelId: secret.id, overrides: store.overrides(secret.id) });
    assert.deepEqual(ana.events("e2ee.rekey").at(-1)!.devices, [ana.device.deviceId, ben.device.deviceId]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("channel permissions: sending, attaching, reacting, deleting others' messages and managing channels follow them", async () => {
  const { store, hub, join, refused, role } = setup();
  const [lobby] = store.channels();
  const ana = join(1, "ana");
  const ben = join(2, "ben");
  const message = await ana.say(lobby.id);
  hub.setOverride(PANEL, lobby.id, "everyone", [], ["text.send", "text.react"]);
  await refused(ben.say(lobby.id), "forbidden");
  await refused(ben.ask({ op: "reaction.add", messageId: message.id, emoji: "👍" }), "forbidden");
  await refused(ben.ask({ op: "thread.create", channelId: lobby.id, name: "t" }), "forbidden");
  await refused(ben.ask({ op: "text.delete", messageId: message.id }), "forbidden");
  await refused(ben.ask({ op: "channel.create", name: "x" }), "forbidden");
  await refused(ben.ask({ op: "channel.permissions", channelId: lobby.id, target: "everyone", allow: [], deny: [] }), "forbidden");
  const mod = role("Mod", ["text.manage", "channel.manage"]);
  hub.setOverride(PANEL, lobby.id, mod.id, ["text.send"], []);
  hub.setMemberRoles(PANEL, 2, [mod.id]);
  await ben.say(lobby.id);
  await ben.ask({ op: "text.delete", messageId: message.id });
  await refused(ben.ask({ op: "channel.permissions", channelId: lobby.id, target: "everyone", allow: ["member.kick"], deny: [] }), "invalid");
  await refused(ben.ask({ op: "channel.permissions", channelId: lobby.id, target: "everyone", allow: ["text.send"], deny: ["text.send"] }), "invalid");
  await refused(ben.ask({ op: "channel.permissions", channelId: lobby.id, target: "nobody", allow: [], deny: [] }), "not_found");
  await ben.ask({ op: "channel.permissions", channelId: lobby.id, target: "everyone", allow: [], deny: [] });
  assert.deepEqual(store.overrides(lobby.id).map((item) => item.target), [mod.id]);
  assert.deepEqual(ana.events("permissions").at(-1)!.permissions[lobby.id], ["channel.view", "voice.connect", "voice.speak", "voice.screenshare", "text.send", "text.attach", "text.react", "thread.create", "poll.create", "watch.start", "command.use"]);
  // An Admin's per-channel permissions are spelled out in full.
  store.grantRole(1, "admin", "test");
  assert.deepEqual(join(1, "ana").events("hello")[0].channelPermissions[lobby.id], [...CHANNEL_KEYS]);
});

test("voice follows permissions: connect to join, speak and screenshare in the grant, and losing them removes you", async () => {
  const { store, hub, join, refused, role } = setup();
  const [lobby, gaming] = store.channels();
  const ana = join(1, "ana");
  store.grantRole(1, "admin", "test");
  const ben = join(2, "ben");
  hub.setOverride(PANEL, lobby.id, "everyone", [], ["voice.speak"]);
  await ben.ask({ op: "channel.join", channelId: lobby.id });
  assert.equal(hub.nativeParticipant(ben.connection)?.microphone, false);
  assert.equal(hub.nativeParticipant(ben.connection)?.screenshare, true);
  // A role that may speak there: the grant follows while he is inside.
  const speaker = role("Speaker", []);
  hub.setOverride(PANEL, lobby.id, speaker.id, ["voice.speak"], []);
  hub.setMemberRoles(PANEL, 2, [speaker.id]);
  assert.equal(hub.nativeParticipant(ben.connection)?.microphone, true);
  assert.equal(hub.nativeParticipant(ben.connection)?.screenshare, true);
  // The channel's own switch still counts.
  await hub.updateChannel(PANEL, lobby.id, { screenshare: false });
  assert.equal(hub.nativeParticipant(ben.connection)?.microphone, true);
  assert.equal(hub.nativeParticipant(ben.connection)?.screenshare, false);
  await ana.ask({ op: "member.mute", userId: 2, muted: true });
  assert.equal(hub.nativeParticipant(ben.connection)?.microphone, false);
  assert.equal(hub.nativeParticipant(ben.connection)?.screenshare, false);

  // Losing voice.connect takes him out.
  hub.setOverride(PANEL, lobby.id, "everyone", [], ["voice.connect"]);
  assert.equal(ben.connection.channelId, null);
  assert.equal(ben.events("moved").at(-1)!.channelId, null);
  assert.equal(hub.nativeParticipant(ben.connection), undefined);
  await refused(ben.ask({ op: "channel.join", channelId: lobby.id }), "forbidden");
  await refused(ana.ask({ op: "member.move", userId: 2, channelId: lobby.id }), "forbidden");
  // Losing view does too.
  await ben.ask({ op: "channel.join", channelId: gaming.id });
  hub.setOverride(PANEL, gaming.id, "everyone", [], ["channel.view"]);
  assert.equal(ben.connection.channelId, null);
  await refused(ben.ask({ op: "channel.join", channelId: gaming.id }), "not_found");
});

test("rank: nobody acts on someone as high or higher, unless they are an Admin", async () => {
  const { hub, join, refused, role } = setup();
  const mod = role("Mod", ["member.kick", "member.mute", "member.move", "member.ban"]);
  const helper = role("Helper", []);
  const ana = join(1, "ana");
  join(2, "ben");
  join(3, "cy");
  hub.setMemberRoles(PANEL, 1, [mod.id]);
  hub.setMemberRoles(PANEL, 2, [mod.id]);
  hub.setMemberRoles(PANEL, 3, [helper.id]);
  for (const op of ["member.kick", "member.ban"]) await refused(ana.ask({ op, userId: 2 }), "forbidden");
  await refused(ana.ask({ op: "member.mute", userId: 2, muted: true }), "forbidden");
  await refused(ana.ask({ op: "member.timeout", userId: 2, minutes: 5 }), "forbidden");
  await refused(ana.ask({ op: "member.move", userId: 2, channelId: null }), "forbidden");
  await ana.ask({ op: "member.timeout", userId: 3, minutes: 5 });
  await ana.ask({ op: "member.mute", userId: 3, muted: true });
  await ana.ask({ op: "member.ban", userId: 3 });
});

test("bans: people who hold member.ban are told when the list changes", async () => {
  const { hub, join, role } = setup();
  const mod = role("Mod", ["member.ban"]);
  const ana = join(1, "ana");
  hub.setMemberRoles(PANEL, 1, [mod.id]);
  const ben = join(2, "ben");
  join(3, "cy");
  await ana.ask({ op: "member.ban", userId: 3, reason: "spam" });
  assert.deepEqual(ana.events("bans").at(-1)!.bans.map((ban: Frame) => [ban.memberId, ban.reason]), [[3, "spam"]]);
  assert.equal(ben.events("bans").length, 0);
  await ana.ask({ op: "member.unban", userId: 3 });
  assert.deepEqual(ana.events("bans").at(-1)!.bans, []);
});

// 3. Several devices at once

test("several devices: one presence with a device count, the same events everywhere, away only when all are", async () => {
  const { store, join } = setup();
  const [lobby] = store.channels();
  const desk = join(1, "ana");
  const laptop = join(1, "ana", { device: makeDevice(1) });
  const ben = join(2, "ben");
  await laptop.registered;
  assert.equal(desk.closed.length, 0, "another device does not replace the first");
  const anaPresence = () => ben.events("presence").at(-1)!.members.filter((member: Frame) => member.id === 1);
  assert.equal(anaPresence().length, 1);
  assert.equal(anaPresence()[0].devices, 2);

  await desk.ask({ op: "voice.state", muted: false, deafened: false, away: true, awayMessage: "afk" });
  assert.equal(anaPresence()[0].away, false);
  await laptop.ask({ op: "voice.state", muted: false, deafened: false, away: true, awayMessage: "" });
  assert.deepEqual([anaPresence()[0].away, anaPresence()[0].awayMessage], [true, "afk"]);

  // Text reaches both; typing from one reaches neither of hers.
  const message = await ben.say(lobby.id);
  assert.equal(desk.events("message").at(-1)!.message.id, message.id);
  assert.equal(laptop.events("message").at(-1)!.message.id, message.id);
  await desk.ask({ op: "typing", channelId: lobby.id });
  assert.equal(laptop.events("typing").length, 0);
  assert.equal(ben.events("typing").length, 1);

  // Read markers go to every connection.
  await desk.ask({ op: "read.mark", channelId: lobby.id, messageId: message.id });
  assert.deepEqual(laptop.events("read").at(-1), { event: "read", channelId: lobby.id, lastReadId: message.id, mentions: 0 });

  // The same device reconnecting replaces only its own connection.
  const again = join(1, "ana", { device: laptop.device });
  await again.registered;
  assert.deepEqual(laptop.closed, [4001]);
  assert.equal(desk.closed.length, 0);
  assert.equal(anaPresence()[0].devices, 2);
});

test("sessions are per connection: one device hanging up ends only its own session", async () => {
  const { hub, join } = setup();
  const desk = join(1, "ana");
  const laptop = join(1, "ana", { device: makeDevice(1) });
  await laptop.registered;
  hub.detach(desk.connection, 1000);
  assert.throws(() => hub.sessionConnection(desk.token), (error) => error instanceof Refusal && error.code === "signed_out");
  assert.equal(hub.attach(desk.token, { send() {}, close() {} }), null);
  assert.equal(hub.sessionConnection(laptop.token), laptop.connection);
  assert.deepEqual(hub.online.get(1), [laptop.connection]);
  // A dropped one can come back with its token, replacing only itself.
  hub.detach(laptop.connection, 1006);
  const back = hub.attach(laptop.token, { send() {}, close() {} })!;
  assert.deepEqual(hub.online.get(1), [back]);
});

test("a text rekey of a hidden channel is only asked of someone who can view it", async () => {
  const { store, hub, join, role } = setup();
  const ben = join(2, "ben");
  const ana = join(1, "ana");
  const cy = join(3, "cy");
  const staff = role("Staff", []);
  const secret = hub.createChannel(PANEL, { name: "staff", kind: "text" });
  hub.setOverride(PANEL, secret.id, "everyone", [], ["channel.view"]);
  hub.setOverride(PANEL, secret.id, staff.id, ["channel.view"], []);
  hub.setMemberRoles(PANEL, 1, [staff.id]);
  hub.setMemberRoles(PANEL, 3, [staff.id]);
  await ana.say(secret.id);
  hub.ban(PANEL, 3, "");
  assert.ok(!ben.events("e2ee.rekey").some((frame) => frame.channelId === secret.id), "ben has been here longest but can't see it");
  assert.deepEqual(ana.events("e2ee.rekey").at(-1), { event: "e2ee.rekey", scope: "text", channelId: secret.id, epoch: 2, devices: [ana.device.deviceId] });
  assert.equal(cy.closed.at(-1), 4002);
  assert.ok(store.latestEpoch(secret.id) === 1);
});

test("voice is on one device at a time: joining from another takes it over", async () => {
  const { store, hub, join } = setup();
  const [lobby, gaming] = store.channels();
  const desk = join(1, "ana");
  const laptop = join(1, "ana", { device: makeDevice(1) });
  const ben = join(2, "ben");
  await desk.ask({ op: "channel.join", channelId: lobby.id });
  await laptop.ask({ op: "channel.join", channelId: gaming.id });
  assert.deepEqual(desk.events("voice.elsewhere").at(-1), { event: "voice.elsewhere", channelId: gaming.id });
  assert.equal(desk.connection.channelId, null);
  assert.equal(hub.nativeParticipant(desk.connection), undefined);
  assert.equal(ben.events("presence").at(-1)!.members.find((member: Frame) => member.id === 1).channelId, gaming.id);
  assert.equal(hub.nativeParticipant(laptop.connection)?.channelId, gaming.id);
  await desk.ask({ op: "channel.join", channelId: gaming.id });
  assert.equal(laptop.events("voice.elsewhere").length, 1);
  assert.equal(hub.nativeParticipant(laptop.connection), undefined);
  assert.equal(hub.nativeParticipant(desk.connection)?.channelId, gaming.id);
});

test("at most five devices at once: a sixth is refused with too_many_devices", async () => {
  const { hub, join, refused } = setup();
  const live = [join(1, "ana")];
  for (let index = 0; index < 4; index += 1) live.push(join(1, "ana", { device: makeDevice(1) }));
  for (const one of live) await one.registered;
  const sixth = join(1, "ana", { device: makeDevice(1) });
  await refused(sixth.registered, "too_many_devices");
  assert.equal(sixth.events("too_many_devices")[0].max, 5);
  assert.deepEqual(sixth.closed, [4004]);
  assert.equal(hub.online.get(1)!.length, 5);
  // A kick ends them all.
  join(2, "admin");
  await hub.kick(PANEL, 1, "");
  assert.ok(live.every((one) => one.closed.includes(4002)));
  assert.equal(hub.online.has(1), false);
});

// Pokes

/** A poke's sealed note as the app makes it; the server checks only its outside. */
const sealedPoke = (from: TestDevice, to: number, toDevices: string[], extra: Frame = {}) => ({
  v: 1, from: from.bundle.userId, to, device: from.deviceId, sentAt: Date.now(),
  wraps: toDevices.map((device) => ({ device, eph: "e", kem: "k", iv: "i", ct: "c" })), iv: "iv", ct: "ct", ...extra,
});

test("pokes reach every device of the person poked, sealed only for them, with member.poke", async () => {
  const { store, join, refused, hub } = setup();
  const ana = join(1, "ana");
  const ben = join(2, "ben");
  const laptop = join(2, "ben", { device: makeDevice(2) });
  const cara = join(3, "cara");
  for (const one of [ana, ben, laptop, cara]) await one.registered;
  assert.ok(store.permissions(1).includes("member.poke"), "everyone may poke by default");

  // A plain poke, and one with a note sealed for both of Ben's devices.
  await ana.ask({ op: "member.poke", userId: 2 });
  const note = sealedPoke(ana.device, 2, [ben.device.deviceId, laptop.device.deviceId]);
  await ana.ask({ op: "member.poke", userId: 2, sealed: note });
  for (const device of [ben, laptop]) {
    const pokes = device.events("poke");
    assert.equal(pokes.length, 2);
    assert.equal(pokes[0].from, 1);
    assert.equal(pokes[0].sealed, null);
    assert.deepEqual(pokes[1].sealed, note);
  }
  assert.equal(cara.events("poke").length, 0);
  assert.equal(ana.events("poke").length, 0);

  // Addressed wrongly, sealed by someone else's device or for someone else's: refused.
  await refused(ana.ask({ op: "member.poke", userId: 2, sealed: sealedPoke(ana.device, 3, [ben.device.deviceId]) }), "invalid");
  await refused(ana.ask({ op: "member.poke", userId: 2, sealed: sealedPoke(cara.device, 2, [ben.device.deviceId], { from: 1 }) }), "invalid");
  await refused(ana.ask({ op: "member.poke", userId: 2, sealed: sealedPoke(ana.device, 2, [cara.device.deviceId]) }), "invalid");
  await refused(ana.ask({ op: "member.poke", userId: 2, sealed: sealedPoke(ana.device, 2, [ben.device.deviceId], { sentAt: Date.now() - 3_600_000 }) }), "invalid");
  await refused(ana.ask({ op: "member.poke", userId: 2, sealed: sealedPoke(ana.device, 2, [ben.device.deviceId], { ct: "x".repeat(40_000) }) }), "too_large");
  // Not yourself, and not someone who isn't connected.
  await refused(ana.ask({ op: "member.poke", userId: 1 }), "invalid");
  store.touchMember(4, "dan", null);
  await refused(ana.ask({ op: "member.poke", userId: 4 }), "not_found");

  // Without member.poke (taken from everyone), refused; a role can give it back.
  const everyone = store.role("everyone")!;
  hub.updateRole(PANEL, "everyone", { permissions: everyone.permissions.filter((key) => key !== "member.poke") });
  await refused(cara.ask({ op: "member.poke", userId: 2 }), "forbidden");
  const pokers = hub.createRole(PANEL, { name: "Pokers", permissions: ["member.poke"] });
  hub.setMemberRoles(PANEL, 3, [pokers.id]);
  await cara.ask({ op: "member.poke", userId: 2 });
  assert.equal(ben.events("poke").at(-1)!.from, 3);
});

test("pokes: five in thirty seconds, then slow_down with retryAfter; timed-out people can't poke", async () => {
  const { join, refused, hub } = setup();
  const ana = join(1, "ana");
  const ben = join(2, "ben");
  await Promise.all([ana.registered, ben.registered]);
  for (let index = 0; index < 5; index += 1) await ana.ask({ op: "member.poke", userId: 2 });
  await assert.rejects(ana.ask({ op: "member.poke", userId: 2 }), (error) => error instanceof Refusal && error.code === "slow_down" && Number(error.extra?.retryAfter) > 0);
  assert.equal(ben.events("poke").length, 5);
  // Ben is timed out: he can't poke back.
  hub.timeout(PANEL, 2, 5);
  await refused(ben.ask({ op: "member.poke", userId: 1 }), "timed_out");
});

test("servers made before pokes give everyone member.poke once", () => {
  const dir = tempDir("migrate-poke");
  const file = joinPath(dir, "voice.db");
  try {
    // A database as it was before pokes: the first seven steps.
    const db = new DatabaseSync(file);
    for (const step of SCHEMA.slice(0, 7)) db.exec(step);
    db.exec(`UPDATE roles SET permissions = '["channel.view","text.send"]' WHERE id = 'everyone'; PRAGMA user_version = 7;`);
    db.close();
    const store = new Store(file);
    assert.deepEqual(store.role("everyone")!.permissions, ["channel.view", "text.send", "member.poke", "poll.create", "watch.start", "command.use"]);
    store.close();
    // A new server has it once, not twice.
    const fresh = new Store(":memory:");
    assert.equal(fresh.role("everyone")!.permissions.filter((key) => key === "member.poke").length, 1);
    fresh.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// 4. Read state and mentions

test("mentions are counted per person until read, an edit never counts anyone twice, and the limits hold", async () => {
  const { store, hub, join, refused, role } = setup();
  const [lobby] = store.channels();
  const ana = join(1, "ana");
  const ben = join(2, "ben");
  const cy = join(3, "cy");
  const none = { users: [], roles: [], everyone: false, here: false };

  const message = await ana.say(lobby.id, { mentions: { ...none, users: [2, 1] } });
  assert.deepEqual(message.mentions, { ...none, users: [2, 1] });
  assert.deepEqual(ben.events("read").at(-1), { event: "read", channelId: lobby.id, lastReadId: 0, mentions: 1 });
  assert.equal(ana.events("read").length, 0, "not the author");
  assert.equal(cy.events("read").length, 0);

  // An edit adds cy; ben is not counted again.
  await ana.ask({ op: "text.edit", messageId: message.id, sealed: makeSealed(ana.device, 1), mentions: { ...none, users: [2, 3] } });
  assert.equal(store.readMarker(2, lobby.id).mentions, 1);
  assert.equal(store.readMarker(3, lobby.id).mentions, 1);
  assert.deepEqual(store.message(message.id)!.mentions, { ...none, users: [2, 3] });
  await ana.ask({ op: "text.edit", messageId: message.id, sealed: makeSealed(ana.device, 1), mentions: { ...none, users: [2] } });
  await ana.ask({ op: "text.edit", messageId: message.id, sealed: makeSealed(ana.device, 1), mentions: { ...none, users: [2, 3] } });
  assert.equal(store.readMarker(3, lobby.id).mentions, 1, "removing and adding back does not count again");

  // Reconnecting brings the count; reading resets it; the marker never moves back.
  assert.deepEqual(join(2, "ben").events("hello")[0].reads, [{ channelId: lobby.id, lastReadId: 0, mentions: 1 }]);
  const later = await ana.say(lobby.id, { mentions: { ...none, users: [2] } });
  assert.equal(store.readMarker(2, lobby.id).mentions, 2);
  await ben.ask({ op: "read.mark", channelId: lobby.id, messageId: message.id });
  assert.deepEqual(store.readMarker(2, lobby.id), { channelId: lobby.id, lastReadId: message.id, mentions: 1 });
  await ben.ask({ op: "read.mark", channelId: lobby.id, messageId: later.id });
  await ben.ask({ op: "read.mark", channelId: lobby.id, messageId: message.id });
  assert.deepEqual(store.readMarker(2, lobby.id), { channelId: lobby.id, lastReadId: later.id, mentions: 0 });
  await refused(ben.ask({ op: "read.mark", channelId: store.channels()[1].id, messageId: later.id }), "not_found");
  // Deleting an unread mention takes it back off the count.
  const gone = await ana.say(lobby.id, { mentions: { ...none, users: [3] } });
  assert.equal(store.readMarker(3, lobby.id).mentions, 2);
  await ana.ask({ op: "text.delete", messageId: gone.id });
  assert.equal(store.readMarker(3, lobby.id).mentions, 1);
  assert.equal(cy.events("read").at(-1)!.mentions, 1);

  // Limits and permissions.
  await refused(ana.say(lobby.id, { mentions: { ...none, users: Array.from({ length: 21 }, (_, index) => index + 10) } }), "invalid");
  const roles = Array.from({ length: 6 }, (_, index) => role(`r${index}`, [], { mentionable: true }).id);
  await refused(ana.say(lobby.id, { mentions: { ...none, roles } }), "invalid");
  await refused(ana.say(lobby.id, { mentions: { ...none, roles: ["nope"] } }), "invalid");
  await refused(ana.say(lobby.id, { mentions: { ...none, everyone: true } }), "forbidden");
  await refused(ana.say(lobby.id, { mentions: { ...none, here: true } }), "forbidden");
  const quiet = role("Quiet", []);
  await refused(ana.say(lobby.id, { mentions: { ...none, roles: [quiet.id] } }), "forbidden");
  await refused(ana.say(lobby.id, { mentions: { ...none, users: [1.5] } }), "invalid");

  // A mentionable role counts its holders.
  hub.setMemberRoles(PANEL, 3, [roles[0]]);
  await ana.say(lobby.id, { mentions: { ...none, roles: [roles[0]] } });
  assert.equal(store.readMarker(3, lobby.id).mentions, 2);
  // @everyone and @here with the permission: everyone who can view, or only those connected.
  const loud = role("Loud", ["text.mentionEveryone"]);
  hub.setMemberRoles(PANEL, 1, [loud.id]);
  store.touchMember(9, "offline", null);
  await ana.say(lobby.id, { mentions: { ...none, here: true } });
  assert.equal(store.readMarker(9, lobby.id).mentions, 0);
  assert.equal(store.readMarker(3, lobby.id).mentions, 3);
  await ana.say(lobby.id, { mentions: { ...none, everyone: true } });
  assert.equal(store.readMarker(9, lobby.id).mentions, 1);
  // Someone who can't see the channel is never counted.
  hub.setOverride(PANEL, lobby.id, "everyone", [], ["channel.view"]);
  hub.setOverride(PANEL, lobby.id, loud.id, ["channel.view"], []);
  const bens = store.readMarker(2, lobby.id).mentions;
  await ana.say(lobby.id, { mentions: { ...none, users: [2], everyone: true } });
  assert.equal(store.readMarker(9, lobby.id).mentions, 1);
  assert.equal(store.readMarker(2, lobby.id).mentions, bens);
});

test("the server's mentions-per-message limit refuses and counts towards the automatic time-out", async () => {
  const { store, join, refused } = setup();
  store.setSetting("spamMentions", "2");
  const [lobby] = store.channels();
  const ana = join(1, "ana");
  await refused(ana.say(lobby.id, { mentions: { users: [2, 3, 4], roles: [], everyone: false, here: false } }), "invalid");
  assert.equal(ana.events("hello")[0].limits.mentions.total, 2);
});

// 6. Pins

test("pins: text.manage pins and unpins, at most 50 a channel, newest pin first", async () => {
  const { store, join, refused } = setup();
  const [lobby] = store.channels();
  const ana = join(1, "ana");
  store.grantRole(1, "admin", "test");
  const ben = join(2, "ben");
  const first = await ana.say(lobby.id);
  const second = await ana.say(lobby.id);
  await refused(ben.ask({ op: "message.pin", messageId: first.id }), "forbidden");
  await ana.ask({ op: "message.pin", messageId: first.id });
  assert.equal(ben.events("pins").at(-1)!.channelId, lobby.id);
  const updated = ben.events("message.updated").at(-1)!.message;
  assert.equal(updated.pinnedBy, 1);
  assert.ok(updated.pinnedAt > 0);
  await new Promise((done) => setTimeout(done, 2));
  await ana.ask({ op: "message.pin", messageId: second.id });
  assert.deepEqual(ids((await ben.ask({ op: "pins.list", channelId: lobby.id })).messages), [second.id, first.id]);
  await ana.ask({ op: "message.unpin", messageId: first.id });
  assert.deepEqual(ids((await ben.ask({ op: "pins.list", channelId: lobby.id })).messages), [second.id]);
  assert.equal(store.message(first.id)!.pinnedAt, null);

  for (let index = 0; index < 49; index += 1) store.pin(store.addMessage(lobby.id, 1, `m${index}`).id, 1);
  await refused(ana.ask({ op: "message.pin", messageId: first.id }), "full");
  // Deleting a pinned message unpins it.
  await ana.ask({ op: "text.delete", messageId: second.id });
  assert.equal(store.pinCount(lobby.id), 49);
  await ana.ask({ op: "message.pin", messageId: first.id });
});

// 7. Threads

test("threads: started from a message or not, kept in the origin's summary, archived when idle and back when someone posts", async () => {
  const { store, hub, join, refused } = setup();
  const [lobby] = store.channels();
  const now = Date.now();
  mock.timers.enable({ apis: ["Date"], now });
  try {
    const ana = join(1, "ana");
    const ben = join(2, "ben");
    const origin = await ana.say(lobby.id);
    const { thread } = await ben.ask({ op: "thread.create", channelId: lobby.id, messageId: origin.id, name: "Plans" });
    assert.deepEqual([thread.kind, thread.parentId, thread.originId, thread.creatorId, thread.archived, thread.locked, thread.count], ["thread", lobby.id, origin.id, 2, false, false, 0]);
    assert.equal(ana.events("thread").at(-1)!.thread.id, thread.id);
    assert.deepEqual(ana.events("message.updated").at(-1)!.message.thread, { id: thread.id, name: "Plans", count: 0, lastAt: null });
    assert.ok(!ids(ana.events("channels").at(-1)?.channels ?? []).includes(thread.id), "not in the sidebar");
    await refused(ana.ask({ op: "thread.create", channelId: lobby.id, messageId: origin.id, name: "Again" }), "invalid");
    await refused(ana.ask({ op: "thread.create", channelId: thread.id, name: "Nested" }), "invalid");
    await refused(ana.ask({ op: "channel.join", channelId: thread.id }), "invalid");

    // A thread has its own epochs and messages; the origin's summary follows.
    const reply = await ana.say(thread.id);
    assert.equal(reply.channelId, thread.id);
    assert.deepEqual(ben.events("message.updated").at(-1)!.message.thread, { id: thread.id, name: "Plans", count: 1, lastAt: reply.createdAt });
    assert.deepEqual(ids((await ben.ask({ op: "threads.list", channelId: lobby.id })).threads), [thread.id]);
    const { thread: loose } = await ana.ask({ op: "thread.create", channelId: lobby.id, name: "Loose" });
    assert.equal(loose.originId, null);

    // Only the starter (or text.manage) changes it; only text.manage locks.
    await refused(ana.ask({ op: "thread.update", threadId: thread.id, name: "Mine" }), "forbidden");
    await ben.ask({ op: "thread.update", threadId: thread.id, name: "Big plans" });
    assert.equal(ana.events("message.updated").at(-1)!.message.thread.name, "Big plans");
    await refused(ben.ask({ op: "thread.update", threadId: thread.id, locked: true }), "forbidden");

    // Seven days without a message: archived, found among the archived ones.
    mock.timers.tick(THREAD_IDLE_MS + 1000);
    assert.deepEqual(ids((await ben.ask({ op: "threads.list", channelId: lobby.id })).threads), []);
    assert.deepEqual(ids((await ben.ask({ op: "threads.list", channelId: lobby.id, archived: true })).threads).sort(), [thread.id, loose.id].sort());
    assert.equal(ana.events("thread").at(-1)!.thread.archived, true);
    // Posting brings it back.
    await ana.say(thread.id);
    assert.equal(store.channel(thread.id)!.kind === "thread" && (store.channel(thread.id) as any).archived, false);
    assert.equal(ben.events("thread").at(-1)!.thread.archived, false);

    // A moderator locks it: only text.manage posts, and posting does not unarchive it.
    const cy = join(3, "cy");
    store.grantRole(3, "admin", "test");
    await cy.ask({ op: "thread.update", threadId: thread.id, locked: true, archived: true });
    await refused(ana.say(thread.id), "forbidden");
    await refused(ben.ask({ op: "thread.update", threadId: thread.id, archived: false }), "forbidden");
    await cy.say(thread.id);
    assert.equal((store.channel(thread.id) as any).archived, true);

    // Deleting the channel deletes its threads.
    const text = hub.createChannel(PANEL, { name: "talk", kind: "text" });
    const { thread: inner } = await ana.ask({ op: "thread.create", channelId: text.id, name: "Inner" });
    await ana.say(inner.id);
    await hub.deleteChannel(PANEL, text.id);
    assert.equal(store.channel(inner.id), undefined);
  } finally {
    mock.timers.reset();
  }
});

test("threads take their channel's permissions, recipients and slow mode", async () => {
  const { store, hub, join, refused, role } = setup();
  const [lobby] = store.channels();
  const ana = join(1, "ana");
  const ben = join(2, "ben");
  await ben.registered;
  const { thread } = await ana.ask({ op: "thread.create", channelId: lobby.id, name: "Side" });
  await ana.say(thread.id);
  // Hidden with its channel.
  const staff = role("Staff", []);
  hub.setMemberRoles(PANEL, 1, [staff.id]);
  hub.setOverride(PANEL, lobby.id, "everyone", [], ["channel.view"]);
  hub.setOverride(PANEL, lobby.id, staff.id, ["channel.view"], []);
  await refused(ben.ask({ op: "text.history", channelId: thread.id }), "not_found");
  await refused(ben.ask({ op: "threads.list", channelId: lobby.id }), "not_found");
  const seen = ben.events("message").length;
  await ana.say(thread.id);
  assert.equal(ben.events("message").length, seen);
  // Its keys go to the channel's viewers only, and a change rekeys it too.
  await refused(ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", thread.id, 2, [ana.device.deviceId, ben.device.deviceId]) }), "invalid");
  hub.setOverride(PANEL, lobby.id, "everyone", [], []);
  assert.ok(ana.events("e2ee.rekey").some((frame) => frame.channelId === thread.id && frame.devices.includes(ben.device.deviceId)));
  // Slow mode comes from the channel.
  await hub.updateChannel(PANEL, lobby.id, { slowmode: 30 });
  assert.equal(store.channel(thread.id)!.slowmode, 30);
  await ben.say(thread.id);
  await refused(ben.say(thread.id), "slow_mode");
  await refused(ben.ask({ op: "channel.update", channelId: thread.id, slowmode: 5 }), "forbidden");
  await refused(hub.updateChannel(PANEL, thread.id, { slowmode: 5 }), "invalid");
});

// 8. Slow mode and anti-spam

test("slow mode: one message per interval per person, retryAfter says when; text.bypassSlowmode ignores it", async () => {
  const { store, hub, join, refused, role } = setup();
  const [lobby] = store.channels();
  const now = Date.now();
  mock.timers.enable({ apis: ["Date"], now });
  try {
    const ana = join(1, "ana");
    const ben = join(2, "ben");
    await refused(hub.updateChannel(PANEL, lobby.id, { slowmode: 21601 }), "invalid");
    await hub.updateChannel(PANEL, lobby.id, { slowmode: 10 });
    assert.equal(ana.events("channels").at(-1)!.channels[0].slowmode, 10);
    await ana.say(lobby.id);
    await ben.say(lobby.id);
    const failure = await ana.say(lobby.id).catch((error) => error as Refusal);
    assert.equal((failure as Refusal).code, "slow_mode");
    assert.equal((failure as Refusal).extra.retryAfter, 10_000);
    mock.timers.tick(4_000);
    await refused(ana.say(lobby.id), "slow_mode");
    mock.timers.tick(6_000);
    await ana.say(lobby.id);
    const fast = role("Fast", ["text.bypassSlowmode"]);
    hub.setMemberRoles(PANEL, 2, [fast.id]);
    await ben.say(lobby.id);
    await ben.say(lobby.id);
    // Slow mode refusals are not anti-spam strikes.
    for (let index = 0; index < 4; index += 1) await refused(ana.say(lobby.id), "slow_mode");
    assert.equal(store.member(1)!.timeoutUntil, null);
  } finally {
    mock.timers.reset();
  }
});

test("anti-spam: going over the rate refuses with retryAfter, three refusals in a minute time out for five minutes", async () => {
  const dir = tempDir("spam");
  const { store, hub, join, refused } = setup(dir);
  const [lobby] = store.channels();
  const now = Date.now();
  mock.timers.enable({ apis: ["Date"], now });
  try {
    store.setSetting("spamMessages", "2");
    const ana = join(1, "ana");
    const ben = join(2, "ben");
    await ana.say(lobby.id);
    mock.timers.tick(1_000);
    await ana.say(lobby.id);
    const failure = await ana.say(lobby.id).catch((error) => error as Refusal);
    assert.equal((failure as Refusal).code, "slow_down");
    assert.equal((failure as Refusal).extra.retryAfter, 9_000);
    await refused(ana.say(lobby.id), "slow_down");
    assert.equal(store.member(1)!.timeoutUntil, null);
    await refused(ana.say(lobby.id), "slow_down");
    const until = now + 1_000 + 5 * 60_000;
    assert.equal(store.member(1)!.timeoutUntil, until);
    assert.equal(ben.events("presence").at(-1)!.members.find((member: Frame) => member.id === 1).timeoutUntil, until);
    assert.equal(ana.events("me").at(-1)!.me.timeoutUntil, until);
    assert.equal(store.auditLog()[0].actor, "anti-spam");

    // Timed out: no posting, reacting, threads, uploads or typing; reading and voice are fine.
    mock.timers.tick(20_000);
    const message = await ben.say(lobby.id);
    await refused(ana.say(lobby.id), "timed_out");
    await refused(ana.ask({ op: "reaction.add", messageId: message.id, emoji: "👍" }), "timed_out");
    await refused(ana.ask({ op: "thread.create", channelId: lobby.id, name: "x" }), "timed_out");
    await refused(hub.addAttachment(ana.connection, lobby.id, "image", 3, Readable.from([Buffer.from("abc")])), "timed_out");
    await ana.ask({ op: "typing", channelId: lobby.id });
    assert.equal(ben.events("typing").length, 0);
    await ana.ask({ op: "text.history", channelId: lobby.id });
    await ana.ask({ op: "channel.join", channelId: lobby.id });
    mock.timers.tick(5 * 60_000);
    await ana.say(lobby.id);

    // Attachments per minute.
    store.setSetting("spamAttachments", "2");
    store.setSetting("spamMessages", "100");
    const upload = async () => (await hub.addAttachment(ben.connection, lobby.id, "image", 3, Readable.from([Buffer.from("abc")]))).id;
    await ben.say(lobby.id, { attachmentIds: [await upload(), await upload()] });
    await refused(ben.say(lobby.id, { attachmentIds: [await upload()] }), "slow_down");
    mock.timers.tick(60_000);
    await ben.say(lobby.id, { attachmentIds: [await upload()] });

    // New members wait, unless they hold a role.
    store.setSetting("spamNewMemberMinutes", "10");
    const cy = join(3, "cy");
    await refused(cy.say(lobby.id), "slow_down");
    hub.setMemberRoles(PANEL, 3, [hub.createRole(PANEL, { name: "Known" }).id]);
    await cy.say(lobby.id);
  } finally {
    mock.timers.reset();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("member.timeout: member.mute and rank; up to a week; 0 lifts it", async () => {
  const { store, join, refused, role, hub } = setup();
  const mod = role("Mod", ["member.mute"]);
  const ana = join(1, "ana");
  hub.setMemberRoles(PANEL, 1, [mod.id]);
  const ben = join(2, "ben");
  await refused(ben.ask({ op: "member.timeout", userId: 1, minutes: 5 }), "forbidden");
  await refused(ana.ask({ op: "member.timeout", userId: 2, minutes: 10_081 }), "invalid");
  await refused(ana.ask({ op: "member.timeout", userId: 2, minutes: -1 }), "invalid");
  await ana.ask({ op: "member.timeout", userId: 2, minutes: 10_080 });
  assert.ok(store.member(2)!.timeoutUntil! > Date.now() + 10_079 * 60_000);
  await refused(ben.say(store.channels()[0].id), "timed_out");
  await ana.ask({ op: "member.timeout", userId: 2, minutes: 0 });
  assert.equal(store.member(2)!.timeoutUntil, null);
  assert.equal(ana.events("presence").at(-1)!.members.find((member: Frame) => member.id === 2).timeoutUntil, null);
  await ben.say(store.channels()[0].id);
});

// 9. History paging

test("history pages before, after and around a message, saying whether there is more either side", async () => {
  const { store, join, refused } = setup();
  const [lobby] = store.channels();
  const ana = join(1, "ana");
  const all = Array.from({ length: 30 }, (_, index) => store.addMessage(lobby.id, 1, `m${index}`).id);
  const page = (request: Frame) => ana.ask({ op: "text.history", channelId: lobby.id, ...request });
  const bodies = (result: Frame) => result.messages.map((message: Frame) => message.body);

  let result = await page({ limit: 10 });
  assert.deepEqual(bodies(result), Array.from({ length: 10 }, (_, index) => `m${20 + index}`));
  assert.deepEqual([result.hasBefore, result.hasAfter, result.hasMore], [true, false, true]);
  result = await page({ before: all[5], limit: 10 });
  assert.deepEqual(bodies(result), ["m0", "m1", "m2", "m3", "m4"]);
  assert.deepEqual([result.hasBefore, result.hasAfter, result.hasMore], [false, true, false]);
  result = await page({ after: all[24], limit: 10 });
  assert.deepEqual(bodies(result), ["m25", "m26", "m27", "m28", "m29"]);
  assert.deepEqual([result.hasBefore, result.hasAfter], [true, false]);
  result = await page({ around: all[15], limit: 10 });
  assert.deepEqual(bodies(result), ["m10", "m11", "m12", "m13", "m14", "m15", "m16", "m17", "m18", "m19"]);
  assert.deepEqual([result.hasBefore, result.hasAfter], [true, true]);
  result = await page({ around: all[1], limit: 7 });
  assert.deepEqual(bodies(result), ["m0", "m1", "m2", "m3", "m4"]);
  assert.deepEqual([result.hasBefore, result.hasAfter], [false, true]);
  result = await page({ after: all[29] });
  assert.deepEqual([result.messages.length, result.hasBefore, result.hasAfter], [0, true, false]);
  assert.equal((await page({})).messages.length, 30);

  await refused(page({ before: all[3], after: all[1] }), "invalid");
  await refused(page({ limit: 101 }), "invalid");
  await refused(page({ limit: 0 }), "invalid");
  await refused(page({ around: "x" }), "invalid");
});

// 10. Categories, channel descriptions and user limits

test("servers from before categories keep their channels, text and roles, and gain the new fields", () => {
  const dir = tempDir("migrate-categories");
  const file = joinPath(dir, "voice.db");
  try {
    // A database as it was before categories: the first eight steps.
    const db = new DatabaseSync(file);
    for (const step of SCHEMA.slice(0, 8)) db.exec(step);
    db.exec(`INSERT INTO settings (key, value) VALUES ('serverId', 'srv_old');
      INSERT INTO channels (id, name, kind, topic, position, created_at, is_default, slowmode) VALUES ('ch_a', 'Lobby', 'voice', 'Hi', 0, 1, 1, 0), ('ch_b', 'Chat', 'text', '', 1, 2, 0, 30);
      INSERT INTO members (id, username, first_seen, last_seen) VALUES (1, 'ana', 1, 1);
      INSERT INTO messages (channel_id, author_id, body, created_at) VALUES ('ch_b', 1, 'hello', 3);
      INSERT INTO channels (id, name, kind, topic, position, parent_id, created_at) VALUES ('th_a', 'A thread', 'thread', '', 0, 'ch_b', 4);
      PRAGMA user_version = 8;`);
    db.close();
    const store = new Store(file);
    assert.equal(store.serverId, "srv_old");
    assert.deepEqual(store.channels().map(({ id, name, topic, slowmode, categoryId, description, userLimit }) => ({ id, name, topic, slowmode, categoryId, description, userLimit })), [
      { id: "ch_a", name: "Lobby", topic: "Hi", slowmode: 0, categoryId: null, description: "", userLimit: 0 },
      { id: "ch_b", name: "Chat", topic: "", slowmode: 30, categoryId: null, description: "", userLimit: 0 },
    ]);
    assert.equal(store.history("ch_b", null, 10).messages[0].body, "hello");
    assert.deepEqual(store.categories(), []);
    // Threads never carry them.
    const thread = store.channel("th_a")!;
    assert.equal(thread.kind, "thread");
    assert.ok(!("categoryId" in thread) && !("description" in thread) && !("userLimit" in thread));
    // The column added by ALTER TABLE keeps its ON DELETE SET NULL.
    assert.equal(store.pragma("foreign_keys"), 1);
    const games = store.createCategory({ name: "Games", icon: "folder" });
    store.updateChannel("ch_a", { categoryId: games.id });
    assert.equal(store.channels()[0].categoryId, games.id);
    store.deleteCategory(games.id);
    assert.deepEqual(store.channels().map((channel) => channel.categoryId), [null, null]);
    store.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("categories: channel.manage makes, renames, re-icons and deletes them, the people who can see them hear, the limits hold", async () => {
  const { store, hub, join, refused, role } = setup();
  const ana = join(1, "ana");
  const ben = join(2, "ben");
  const staff = role("Staff", ["channel.manage"]);
  hub.setMemberRoles(PANEL, 1, [staff.id]);
  assert.deepEqual(ben.events("hello")[0].categories, []);

  await refused(ben.ask({ op: "category.create", name: "Games", icon: "sports_esports" }), "forbidden");
  const { category } = await ana.ask({ op: "category.create", name: "  Games ", icon: "sports_esports" });
  assert.deepEqual(category, { id: category.id, name: "Games", icon: "sports_esports", position: 0, image: null });
  assert.match(category.id, /^ca_\w{12}$/);
  assert.deepEqual(ana.events("categories").at(-1)!.categories, [category]);
  // An empty category holds nothing ben can see, so he is not told of it.
  assert.equal(ben.events("categories").length, 0);
  const second = hub.createCategory(PANEL, { name: "Events", icon: "calendar_month" });
  assert.equal(second.position, 1);

  await refused(ana.ask({ op: "category.create", name: "", icon: "folder" }), "invalid");
  await refused(ana.ask({ op: "category.create", name: "x".repeat(41), icon: "folder" }), "invalid");
  await refused(ana.ask({ op: "category.create", name: "Odd", icon: "not_an_icon" }), "invalid");
  await refused(ana.ask({ op: "category.create", name: "Odd" }), "invalid");

  const { category: renamed } = await ana.ask({ op: "category.update", categoryId: category.id, name: "Gaming", icon: "bolt" });
  assert.deepEqual([renamed.name, renamed.icon], ["Gaming", "bolt"]);
  assert.equal((await ana.ask({ op: "category.update", categoryId: category.id, icon: "star" })).category.name, "Gaming");
  await refused(ana.ask({ op: "category.update", categoryId: category.id, icon: "nope" }), "invalid");
  await refused(ana.ask({ op: "category.update", categoryId: "ca_missing", name: "X" }), "not_found");
  await refused(ben.ask({ op: "category.update", categoryId: category.id, name: "Mine" }), "forbidden");
  await refused(ben.ask({ op: "category.delete", categoryId: category.id }), "forbidden");
  assert.deepEqual(ana.events("categories").at(-1)!.categories.map((item: Frame) => [item.name, item.icon]), [["Gaming", "star"], ["Events", "calendar_month"]]);
  assert.equal(ben.events("categories").length, 0);

  // Filing a channel he can see under one tells him of that one; a rename too.
  const [lobby, gaming] = store.channels();
  await ana.ask({ op: "channel.update", channelId: lobby.id, categoryId: category.id });
  assert.equal(ben.events("channels").at(-1)!.channels[0].categoryId, category.id);
  assert.deepEqual(ben.events("categories").at(-1)!.categories.map((item: Frame) => item.name), ["Gaming"]);
  await ana.ask({ op: "channel.update", channelId: gaming.id, categoryId: second.id });
  assert.deepEqual(ben.events("categories").at(-1)!.categories.map((item: Frame) => item.id), [category.id, second.id]);
  const told = ben.events("categories").length;
  await ana.ask({ op: "channel.update", channelId: gaming.id, name: "Games" });
  assert.equal(ben.events("categories").length, told, "sent only when it changed");

  // Deleting one leaves its channels, uncategorised: channels first, then categories.
  await ana.ask({ op: "category.delete", categoryId: category.id });
  assert.equal(store.channels()[0].categoryId, null);
  assert.equal(ben.events("channels").at(-1)!.channels[0].categoryId, null);
  assert.deepEqual(ben.events("categories").at(-1)!.categories.map((item: Frame) => item.id), [second.id]);
  const last = ben.frames.map((frame) => frame.event).filter((event) => event === "channels" || event === "categories").slice(-2);
  assert.deepEqual(last, ["channels", "categories"]);
  await refused(ana.ask({ op: "category.delete", categoryId: category.id }), "not_found");
  assert.deepEqual(store.auditLog().filter((entry) => entry.action.startsWith("category.")).map((entry) => entry.action).reverse(),
    ["category.create", "category.create", "category.update", "category.update", "category.delete"]);

  // At most 50.
  for (let index = store.categories().length; index < 50; index += 1) hub.createCategory(PANEL, { name: `C${index}`, icon: "folder" });
  await refused(() => hub.createCategory(PANEL, { name: "One more", icon: "folder" }), "full");
});

test("channels take a category, a description and, voice only, a user limit", async () => {
  const { store, hub, join, refused } = setup();
  const ana = join(1, "ana");
  store.grantRole(1, "admin", "test");
  const games = hub.createCategory(PANEL, { name: "Games", icon: "sports_esports" });

  const { channel } = await ana.ask({ op: "channel.create", name: "Raid", categoryId: games.id, description: " Line one\nLine two \u0007", userLimit: 5 });
  assert.deepEqual([channel.categoryId, channel.description, channel.userLimit], [games.id, "Line one\nLine two", 5]);
  const { channel: chat } = await ana.ask({ op: "channel.create", name: "chat", kind: "text" });
  assert.deepEqual([chat.categoryId, chat.description, chat.userLimit], [null, "", 0]);
  assert.equal(ana.events("hello")[0].channels[0].userLimit, 0);

  await refused(ana.ask({ op: "channel.create", name: "Big", kind: "text", userLimit: 3 }), "invalid");
  await refused(ana.ask({ op: "channel.update", channelId: chat.id, userLimit: 3 }), "invalid");
  await ana.ask({ op: "channel.update", channelId: chat.id, userLimit: 0, description: "Rules\n\n1. Be nice" });
  assert.equal(store.channels().find((item) => item.id === chat.id)!.description, "Rules\n\n1. Be nice");
  for (const userLimit of [-1, 100, 2.5, "5"]) await refused(ana.ask({ op: "channel.update", channelId: channel.id, userLimit }), "invalid");
  await refused(ana.ask({ op: "channel.update", channelId: channel.id, description: "x".repeat(2001) }), "invalid");
  await ana.ask({ op: "channel.update", channelId: channel.id, description: "x".repeat(2000), userLimit: 99 });
  await refused(ana.ask({ op: "channel.update", channelId: channel.id, categoryId: "ca_missing" }), "not_found");
  await refused(ana.ask({ op: "channel.update", channelId: channel.id, categoryId: 7 }), "invalid");
  const { channel: cleared } = await ana.ask({ op: "channel.update", channelId: channel.id, categoryId: null, userLimit: 0 });
  assert.deepEqual([cleared.categoryId, cleared.userLimit, cleared.description.length], [null, 0, 2000]);
  // Leaving them out changes nothing.
  await ana.ask({ op: "channel.update", channelId: channel.id, categoryId: games.id });
  assert.equal((await ana.ask({ op: "channel.update", channelId: channel.id, name: "Raid night" })).channel.categoryId, games.id);
});

test("a full voice channel refuses newcomers with full, except channel.manage, a moderator's move, and whoever is already in or reconnecting", async () => {
  const { store, hub, join, refused, role } = setup();
  // The default channel (Lobby) can't have a limit; Gaming gets one.
  const [lobby, gaming] = store.channels();
  hub.updateChannel(PANEL, gaming.id, { userLimit: 2 });
  const ana = join(1, "ana");
  const ben = join(2, "ben");
  const cy = join(3, "cy");
  await ana.ask({ op: "channel.join", channelId: gaming.id });
  await ben.ask({ op: "channel.join", channelId: gaming.id });
  await assert.rejects(cy.ask({ op: "channel.join", channelId: gaming.id }), (error) => error instanceof Refusal && error.code === "full" && error.message === "This channel is full.");

  // Joining again where you already are is fine, from this device or another.
  await ana.ask({ op: "channel.join", channelId: gaming.id });
  const second = join(1, "ana", { device: makeDevice(1) });
  await second.ask({ op: "channel.join", channelId: gaming.id });
  assert.equal(second.connection.channelId, gaming.id);

  // A dropped connection keeps its seat while the session can come back.
  hub.detach(ben.connection, 1006);
  await refused(cy.ask({ op: "channel.join", channelId: gaming.id }), "full");
  const again = hub.attach(ben.token, { send() {}, close() {} })!;
  // The app registers its encryption device on every connect.
  await hub.handle(again, { op: "device.register", bundle: ben.device.bundle });
  await hub.handle(again, { op: "channel.join", channelId: gaming.id });
  assert.equal(again.channelId, gaming.id);

  // Leaving frees a seat.
  await hub.handle(again, { op: "channel.leave" });
  await cy.ask({ op: "channel.join", channelId: gaming.id });
  await cy.ask({ op: "channel.join", channelId: lobby.id });

  // channel.manage (and so Admin) walks in; a moderator's move puts anyone in.
  const dan = join(4, "dan");
  await hub.handle(again, { op: "channel.join", channelId: gaming.id });
  await refused(dan.ask({ op: "channel.join", channelId: gaming.id }), "full");
  hub.setMemberRoles(PANEL, 4, [role("Builder", ["channel.manage"]).id]);
  await dan.ask({ op: "channel.join", channelId: gaming.id });
  const mover = role("Mover", ["member.move"]);
  hub.setMemberRoles(PANEL, 1, [mover.id]);
  await second.ask({ op: "member.move", userId: 3, channelId: gaming.id });
  assert.equal(cy.connection.channelId, gaming.id);
  assert.equal(hub.presence().filter((person) => person.channelId === gaming.id).length, 4);
});

test("the server lists its features in /api/info and hello", () => {
  const { hub, join } = setup();
  const features = ["categories", "channel.description", "channel.limit", "members.list", "category.image", "member.leave"];
  assert.deepEqual(hub.info().features, features);
  assert.deepEqual(join(1, "ana").events("hello")[0].features, features);
  assert.equal(hub.info().protocol, 2);
});

/** The people a hub is keeping a voice seat for. */
const seated = (hub: Hub) => [...(hub as unknown as { seats: Map<number, unknown> }).seats.keys()];

test("a seat is kept for the device that takes over, and given up by a clean close", async () => {
  const { store, hub, join, refused } = setup();
  const [, gaming] = store.channels();
  hub.updateChannel(PANEL, gaming.id, { userLimit: 1 });
  const ana = join(1, "ana");
  const ben = join(2, "ben");
  await ana.registered;
  await ana.ask({ op: "channel.join", channelId: gaming.id });

  // The same device connects again with a new session: the old connection is replaced, the seat kept for the new one.
  const handover = join(1, "ana", { device: ana.device });
  await handover.registered;
  assert.deepEqual(ana.closed, [4001]);
  assert.deepEqual(seated(hub), [1]);
  await refused(ben.ask({ op: "channel.join", channelId: gaming.id }), "full");
  await handover.ask({ op: "channel.join", channelId: gaming.id });
  assert.deepEqual(seated(hub), []);

  // Handed over again, then the new connection hangs up cleanly without rejoining: the seat goes.
  const third = join(1, "ana", { device: ana.device });
  await third.registered;
  assert.deepEqual(seated(hub), [1]);
  hub.detach(third.connection, 1000);
  assert.deepEqual(seated(hub), []);
  await ben.ask({ op: "channel.join", channelId: gaming.id });
  await ben.ask({ op: "channel.leave" });

  // A clean close from inside the channel keeps no seat either.
  const back = join(1, "ana", { device: makeDevice(1) });
  await back.ask({ op: "channel.join", channelId: gaming.id });
  hub.detach(back.connection, 1000);
  assert.deepEqual(seated(hub), []);
  await ben.ask({ op: "channel.join", channelId: gaming.id });
});

test("a seat runs out with the session's grace period, and the periodic sweep clears it", async () => {
  const now = Date.now();
  mock.timers.enable({ apis: ["Date"], now });
  try {
    const { store, hub, join, refused } = setup();
    const [, gaming] = store.channels();
    hub.updateChannel(PANEL, gaming.id, { userLimit: 1 });
    const ana = join(1, "ana");
    const ben = join(2, "ben");
    await ana.ask({ op: "channel.join", channelId: gaming.id });
    hub.detach(ana.connection, 1006);
    mock.timers.tick(SESSION_GRACE_MS - 1000);
    hub.sweepSessions();
    assert.deepEqual(seated(hub), [1]);
    await refused(ben.ask({ op: "channel.join", channelId: gaming.id }), "full");
    mock.timers.tick(2000);
    hub.sweepSessions();
    assert.deepEqual(seated(hub), []);
    assert.equal(hub.attach(ana.token, { send() {}, close() {} }), null, "the session is gone too");
    await ben.ask({ op: "channel.join", channelId: gaming.id });
  } finally {
    mock.timers.reset();
  }
});

test("seats go when voice goes offline, on a kick, ban or move out of voice, and with their channel", async () => {
  const { store, hub, join, role } = setup();
  const [, gaming] = store.channels();
  // Each stays online on one device, so a kick or move can reach them.
  for (const [id, username] of [[1, "ana"], [2, "ben"], [3, "cy"]] as const) join(id, username);
  /** Puts someone in Gaming on another device and drops that connection, leaving a seat. */
  const dropIn = async (id: number, username: string) => {
    const inVoice = join(id, username, { device: makeDevice(id) });
    await inVoice.ask({ op: "channel.join", channelId: gaming.id });
    hub.detach(inVoice.connection, 1006);
    assert.ok(seated(hub).includes(id), `${username} has a seat`);
  };

  await dropIn(1, "ana");
  hub.voiceChanged("stopped");
  assert.deepEqual(seated(hub), []);
  hub.voiceChanged("running");

  await dropIn(2, "ben");
  hub.kick(PANEL, 2, "");
  assert.deepEqual(seated(hub), []);

  await dropIn(1, "ana");
  hub.ban(PANEL, 1, "");
  assert.deepEqual(seated(hub), []);

  await dropIn(3, "cy");
  const dan = join(4, "dan");
  hub.setMemberRoles(PANEL, 4, [role("Mover", ["member.move"]).id]);
  await dan.ask({ op: "member.move", userId: 3, channelId: null });
  assert.deepEqual(seated(hub), []);

  await dropIn(3, "cy");
  await hub.deleteChannel(PANEL, gaming.id);
  assert.deepEqual(seated(hub), []);
});

test("lowering a user limit below how many are in removes nobody and keeps newcomers out until there is room", async () => {
  const { store, hub, join, refused } = setup();
  const [, gaming] = store.channels();
  hub.updateChannel(PANEL, gaming.id, { userLimit: 5 });
  const people = [join(1, "ana"), join(2, "ben"), join(3, "cy")];
  for (const person of people) await person.ask({ op: "channel.join", channelId: gaming.id });
  await hub.updateChannel(PANEL, gaming.id, { userLimit: 2 });
  assert.deepEqual(people.map((person) => person.connection.channelId), [gaming.id, gaming.id, gaming.id]);
  assert.ok(people.every((person) => !person.events("moved").length));
  const dan = join(4, "dan");
  await refused(dan.ask({ op: "channel.join", channelId: gaming.id }), "full");
  await people[0].ask({ op: "channel.leave" });
  await refused(dan.ask({ op: "channel.join", channelId: gaming.id }), "full");
  await people[1].ask({ op: "channel.leave" });
  await dan.ask({ op: "channel.join", channelId: gaming.id });
});

test("the default channel never has a user limit", async () => {
  const { store, hub, refused } = setup();
  const [lobby, gaming] = store.channels();
  assert.ok(lobby.isDefault);
  await assert.rejects(hub.updateChannel(PANEL, lobby.id, { userLimit: 3 }),
    (error) => error instanceof Refusal && error.code === "invalid" && error.message === "The default channel can't have a user limit.");
  await hub.updateChannel(PANEL, lobby.id, { userLimit: 0, name: "Lobby" });
  await hub.updateChannel(PANEL, gaming.id, { userLimit: 3 });
  await refused(hub.updateChannel(PANEL, gaming.id, { isDefault: true }), "invalid");
  await refused(hub.updateChannel(PANEL, gaming.id, { isDefault: true, userLimit: 4 }), "invalid");
  const made = await hub.updateChannel(PANEL, gaming.id, { isDefault: true, userLimit: 0 });
  assert.deepEqual([made.isDefault, made.userLimit], [true, 0]);
  await refused(hub.updateChannel(PANEL, gaming.id, { userLimit: 2 }), "invalid");
  // Lobby, no longer the default, may have one.
  await hub.updateChannel(PANEL, lobby.id, { userLimit: 2 });

  // On a server without a default, the first voice channel becomes it, so it can't be made with a limit.
  (store as unknown as { db: DatabaseSync }).db.exec("UPDATE channels SET is_default = 0");
  await refused(() => hub.createChannel(PANEL, { name: "Big", userLimit: 4 }), "invalid");
  assert.equal(hub.createChannel(PANEL, { name: "Notes", kind: "text" }).isDefault, false);
  const first = hub.createChannel(PANEL, { name: "Hall" });
  assert.deepEqual([first.isDefault, first.userLimit], [true, 0]);
  assert.equal(hub.createChannel(PANEL, { name: "Small", userLimit: 4 }).userLimit, 4);
});

test("people only hear of categories holding a channel they can see; channel.manage hears of all", async () => {
  const { store, hub, join, role } = setup();
  const [lobby, gaming] = store.channels();
  const raiders = role("Raiders", []);
  hub.setOverride(PANEL, gaming.id, "everyone", [], ["channel.view"]);
  hub.setOverride(PANEL, gaming.id, raiders.id, ["channel.view"], []);
  const open = hub.createCategory(PANEL, { name: "Open", icon: "folder" });
  const secret = hub.createCategory(PANEL, { name: "Secret", icon: "lock" });
  const empty = hub.createCategory(PANEL, { name: "Empty", icon: "star" });
  await hub.updateChannel(PANEL, lobby.id, { categoryId: open.id });
  await hub.updateChannel(PANEL, gaming.id, { categoryId: secret.id });

  const ben = join(2, "ben");
  assert.deepEqual(ids(ben.events("hello")[0].categories), [open.id]);
  store.touchMember(3, "cy", null);
  hub.setMemberRoles(PANEL, 3, [role("Builder", ["channel.manage"]).id]);
  const cy = join(3, "cy");
  assert.deepEqual(ids(cy.events("hello")[0].categories), [open.id, secret.id, empty.id]);

  // Gaining access to its only channel sends it, in order; losing it takes it away.
  hub.setMemberRoles(PANEL, 2, [raiders.id]);
  assert.deepEqual(ids(ben.events("categories").at(-1)!.categories), [open.id, secret.id]);
  hub.setMemberRoles(PANEL, 2, []);
  assert.deepEqual(ids(ben.events("categories").at(-1)!.categories), [open.id]);
  // Renaming a category he can't see tells him nothing.
  const told = ben.events("categories").length;
  hub.updateCategory(PANEL, secret.id, { name: "Hidden" });
  assert.equal(ben.events("categories").length, told);
  assert.equal(cy.events("categories").at(-1)!.categories[1].name, "Hidden");
  // A new channel he can see under the empty one brings it.
  hub.createChannel(PANEL, { name: "Notes", kind: "text", categoryId: empty.id });
  assert.deepEqual(ids(ben.events("categories").at(-1)!.categories), [open.id, empty.id]);
});

test("names lose control, line-break, zero-width and bidi characters; topics lose the invisible ones", async () => {
  const { hub, refused } = setup();
  const channel = hub.createChannel(PANEL, { name: "\u202egen\u200beral\n\t\u0085\u007f", topic: "Read\u200f the \u2066rules\u2069\nplease" });
  assert.equal(channel.name, "general");
  assert.equal(channel.topic, "Read the rules\nplease");
  // A joiner inside an emoji stays; one between letters goes.
  assert.equal(hub.createChannel(PANEL, { name: "\u{1F469}\u200d\u{1F4BB} de\u200dv" }).name, "\u{1F469}\u200d\u{1F4BB} dev");
  assert.equal(hub.createCategory(PANEL, { name: "\ufeffGames\u200c\u2060", icon: "folder" }).name, "Games");
  assert.equal(hub.createRole(PANEL, { name: "Mod\r\n\u202d" }).name, "Mod");
  // Length is checked after stripping; nothing visible is no name.
  assert.equal(hub.createChannel(PANEL, { name: "x".repeat(40) + "\u200b".repeat(5) }).name.length, 40);
  await refused(() => hub.createChannel(PANEL, { name: "\u200b\u202e\n" }), "invalid");
  await refused(() => hub.createCategory(PANEL, { name: "\ufeff", icon: "folder" }), "invalid");
});

test("channel and category changes are rate limited per person with slow_down; the panel is not", async () => {
  const now = Date.now();
  mock.timers.enable({ apis: ["Date"], now });
  try {
    const { store, hub, join, refused } = setup();
    hub.adminBurst = ADMIN_BURST;
    const [, gaming] = store.channels();
    const ana = join(1, "ana");
    const ben = join(2, "ben");
    store.grantRole(1, "admin", "test");
    store.grantRole(2, "admin", "test");
    for (let index = 0; index < ADMIN_BURST; index += 1) await ana.ask({ op: "channel.update", channelId: gaming.id, topic: `t${index}` });
    await assert.rejects(ana.ask({ op: "category.create", name: "Games", icon: "folder" }),
      (error) => error instanceof Refusal && error.code === "slow_down" && error.extra.retryAfter === 1000);
    await refused(ana.ask({ op: "channel.reorder", ids: [] }), "slow_down");
    // Others have their own budget, other requests are not counted, and the panel goes straight through.
    await ben.ask({ op: "channel.update", channelId: gaming.id, topic: "ben" });
    await ana.ask({ op: "voice.state", muted: true, deafened: false });
    for (let index = 0; index < 20; index += 1) await hub.updateChannel(PANEL, gaming.id, { topic: `p${index}` });
    // It refills one a second.
    mock.timers.tick(1000);
    await ana.ask({ op: "channel.update", channelId: gaming.id, topic: "again" });
    await refused(ana.ask({ op: "channel.update", channelId: gaming.id, topic: "too soon" }), "slow_down");
    mock.timers.tick(5000);
    for (let index = 0; index < 5; index += 1) await ana.ask({ op: "channel.update", channelId: gaming.id, topic: `r${index}` });
    await refused(ana.ask({ op: "channel.update", channelId: gaming.id, topic: "over" }), "slow_down");
  } finally {
    mock.timers.reset();
  }
});

// 11. The member roster and category icons

const PNG = Buffer.from("89504e470d0a1a0a0000000d49484452", "hex");
const GIF = Buffer.from("GIF89a\x01\x00\x01\x00", "latin1");

test("member.list gives everyone the server knows, banned people left out, and member.known keeps it current", async () => {
  const { store, hub, join, refused, role } = setup();
  const ana = join(1, "ana");
  const ben = join(2, "ben");
  const cy = join(3, "cy");
  const dan = join(4, "dan");
  const staff = role("Staff", ["channel.view"]);
  hub.setMemberRoles(PANEL, 1, [staff.id]);
  const left = Date.now();
  hub.detach(cy.connection, 1000);
  hub.ban(PANEL, 4, "spam");
  assert.ok(dan.closed.length);
  // Everyone still here hears the banned person leaves the roster; not dan himself.
  assert.deepEqual(ben.events("member.forgotten"), [{ event: "member.forgotten", userId: 4 }]);
  assert.equal(dan.events("member.forgotten").length, 0);

  const { members, more } = await ben.ask({ op: "member.list" });
  assert.equal(more, false);
  assert.deepEqual(members.map((member: Frame) => Object.keys(member)), [0, 1, 2].map(() => ["userId", "name", "roleIds", "lastSeen"]));
  assert.deepEqual(members.map(({ userId, name, roleIds }: Frame) => ({ userId, name, roleIds })), [
    { userId: 1, name: "ana", roleIds: [staff.id] },
    { userId: 2, name: "ben", roleIds: [] },
    { userId: 3, name: "cy", roleIds: [] },
  ]);
  // Last seen is when their last connection closed: null while it never has.
  assert.deepEqual([members[0].lastSeen, members[1].lastSeen], [null, null]);
  assert.ok(members[2].lastSeen >= left);
  // Not while another of their connections stays open.
  const two = [join(6, "fay"), join(6, "fay")];
  hub.detach(two[0].connection, 1000);
  assert.equal(store.knownMember(6)!.lastSeen, null);
  hub.detach(two[1].connection, 1000);
  assert.equal(typeof store.knownMember(6)!.lastSeen, "number");

  // Someone new, a new name and a change of roles are announced; the same name again is not.
  const known = () => ana.events("member.known").map((frame) => frame.member);
  // ben, cy and dan were new when they connected after her, and she was given a role.
  assert.deepEqual(known().map((member) => member.userId), [2, 3, 4, 1, 6]);
  join(5, "ed");
  assert.deepEqual(known().at(-1), { userId: 5, name: "ed", roleIds: [], lastSeen: null });
  join(3, "cy");
  assert.equal(known().length, 6, "a returning name is nothing new");
  join(3, "cyrus");
  assert.deepEqual([known().at(-1).userId, known().at(-1).name], [3, "cyrus"]);
  hub.setMemberRoles(PANEL, 2, [staff.id]);
  assert.deepEqual([known().at(-1).userId, known().at(-1).roleIds], [2, [staff.id]]);
  const count = known().length;
  hub.reorderRoles(PANEL, [staff.id]);
  assert.equal(known().length, count, "reordering roles changes nobody's");
  hub.deleteRole(PANEL, staff.id);
  assert.deepEqual(known().slice(count).map((member) => [member.userId, member.roleIds]), [[1, []], [2, []]]);
  // A privilege key's Admin role, granted before the hub hears of it.
  const { key } = store.createPrivilegeKey("for ben");
  await ben.ask({ op: "key.redeem", key });
  assert.deepEqual([known().at(-1).userId, known().at(-1).roleIds], [2, ["admin"]]);

  // Never of a banned person; an unbanned one is back.
  const before = known().length;
  hub.setMemberRoles(PANEL, 4, ["admin"]);
  assert.equal(known().length, before);
  hub.setMemberRoles(PANEL, 4, []);
  hub.unban(PANEL, 4);
  assert.deepEqual(known().at(-1), { userId: 4, name: "dan", roleIds: [], lastSeen: store.knownMember(4)!.lastSeen });
  assert.equal(typeof known().at(-1).lastSeen, "number", "the ban closed his connection");
  assert.deepEqual((await ana.ask({ op: "member.list" })).members.map((member: Frame) => member.userId), [1, 2, 3, 4, 5, 6]);

  await refused(ana.ask({ op: "member.list", after: "x" }), "invalid");
  await refused(ana.ask({ op: "member.list", after: -1 }), "invalid");
});

test("removing inactive members: only the long unseen who are not connected or banned, one rekey, one audit entry", async () => {
  const { store, hub, join, refused, role } = setup();
  const day = 24 * 60 * 60 * 1000;
  const ana = join(1, "ana");
  const ben = join(2, "ben");
  const cy = join(3, "cy");
  const dan = join(4, "dan");
  await Promise.all([ana.registered, ben.registered, cy.registered, dan.registered]);
  const staff = role("Staff", ["channel.view"]);
  hub.setMemberRoles(PANEL, 2, [staff.id]);
  // ben, cy and dan disconnect; ben and dan long ago, cy recently. dan is banned. ana stays online, though her sign-in is old.
  for (const person of [ben, cy, dan]) hub.detach(person.connection, 1000);
  const long = Date.now() - 120 * day;
  (store as unknown as { db: { exec(sql: string): void } }).db.exec(`UPDATE members SET left_at = ${long}, last_seen = ${long} WHERE id IN (1, 2, 4)`);
  hub.ban(PANEL, 4, "spam");
  assert.deepEqual(hub.inactiveMembers(90), [2]);
  assert.deepEqual(hub.inactiveMembers(7).sort(), [2]);
  await refused(() => hub.inactiveMembers(6), "invalid");
  await refused(() => hub.pruneInactive(PANEL, 3651), "invalid");
  await refused(() => hub.pruneInactive({ name: "mod", memberId: 1, permissions: ["member.kick"] }, 90), "forbidden");

  const rekeys = (hub as unknown as { requestTextRekeys: () => void });
  let rekeyed = 0;
  const original = rekeys.requestTextRekeys.bind(hub);
  rekeys.requestTextRekeys = () => { rekeyed += 1; original(); };
  const forgottenBefore = ana.events("member.forgotten").length;
  assert.equal(hub.pruneInactive(PANEL, 90), 1);
  assert.deepEqual(store.memberRoles(2), []);
  assert.deepEqual(store.devicesOf(2), []);
  assert.ok(store.devicesOf(3).length === 1, "cy was seen recently and keeps her device");
  assert.deepEqual(ana.events("member.forgotten").slice(forgottenBefore), [{ event: "member.forgotten", userId: 2 }]);
  assert.ok(rekeyed >= 1 && rekeyed <= 2, `one rekey for all, plus at most one for the role change (${rekeyed})`);
  assert.deepEqual((await ana.ask({ op: "member.list" })).members.map((member: Frame) => member.userId), [1, 3]);
  assert.equal(store.auditLog().filter((entry) => entry.action === "members.prune").length, 1);
  assert.match(store.auditLog()[0].detail, /^1 inactive for 90\+ days$/);
  // dan's ban is untouched; nothing left to remove.
  assert.ok(store.banFor(4));
  assert.equal(hub.pruneInactive(PANEL, 90), 0);
  // ben comes back as a new member.
  join(2, "ben");
  assert.deepEqual((await ana.ask({ op: "member.list" })).members.map((member: Frame) => member.userId), [1, 2, 3]);
});

test("member.leave drops roles, devices and the list entry; signing in again is a new member; a ban stays", async () => {
  const { store, hub, join, role } = setup();
  const ana = join(1, "ana");
  const ben = join(2, "ben");
  await Promise.all([ana.registered, ben.registered]);
  const staff = role("Staff", ["channel.view", "member.kick"]);
  hub.setMemberRoles(PANEL, 2, [staff.id, "admin"]);
  const general = store.channels().find((channel) => channel.kind === "voice")!;
  await ben.ask({ op: "channel.join", channelId: general.id });
  assert.equal(store.devicesOf(2).length, 1);

  assert.deepEqual(await ben.ask({ op: "member.leave" }), {});
  // Roles and devices go at once; the reply comes before the close.
  assert.deepEqual(store.memberRoles(2), []);
  assert.deepEqual(store.devicesOf(2), []);
  assert.equal(ben.connection.channelId, null);
  assert.equal(ben.closed.length, 0);
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(ben.events("left"), [{ event: "left", reason: "" }]);
  assert.deepEqual(ben.closed, [4002]);
  // Everyone else drops him from the User List, and his devices from text keys.
  assert.deepEqual(ana.events("member.forgotten"), [{ event: "member.forgotten", userId: 2 }]);
  assert.ok(ana.events("devices").at(-1)!.devices.every((bundle: Frame) => bundle.deviceId !== ben.device.deviceId));
  assert.deepEqual((await ana.ask({ op: "member.list" })).members.map((member: Frame) => member.userId), [1]);
  assert.ok(store.auditLog().some((entry) => entry.action === "member.leave" && entry.actor === "ben"));
  // Roles changing is announced, but never of someone who left.
  const announced = ana.events("member.known").length;
  hub.setMemberRoles(PANEL, 2, [staff.id]);
  assert.equal(ana.events("member.known").length, announced);
  hub.setMemberRoles(PANEL, 2, []);

  // Back again: listed, announced, with no roles.
  const before = ana.events("member.known").length;
  join(2, "ben");
  assert.deepEqual(ana.events("member.known").slice(before).map((frame) => frame.member), [{ userId: 2, name: "ben", roleIds: [], lastSeen: store.knownMember(2)!.lastSeen }]);
  assert.deepEqual((await ana.ask({ op: "member.list" })).members.map((member: Frame) => member.userId), [1, 2]);

  // A banned person who left is still banned.
  hub.ban(PANEL, 2, "spam");
  assert.throws(() => hub.createSession({ id: 2, username: "ben", avatar: null }, undefined), (error) => error instanceof Refusal && error.code === "banned");
});

test("member.list pages a large roster by user id", async () => {
  const { store, join } = setup();
  const ana = join(1, "ana");
  for (let id = 2; id <= MEMBER_PAGE + 5; id += 1) store.touchMember(id, `p${id}`, null);
  const first = await ana.ask({ op: "member.list" });
  assert.deepEqual([first.members.length, first.more, first.members[0].userId], [MEMBER_PAGE, true, 1]);
  const second = await ana.ask({ op: "member.list", after: first.members.at(-1).userId });
  assert.deepEqual([second.members.map((member: Frame) => member.userId), second.more], [[1001, 1002, 1003, 1004, 1005], false]);
});

test("a category icon is uploaded, replaced and removed from the panel, sent with the category and kept on disk only while in use", async () => {
  const dir = tempDir("category-icons");
  try {
    const { store, hub, join, refused, role } = setup(dir);
    const ana = join(1, "ana");
    const ben = join(2, "ben");
    const staff = role("Staff", ["channel.manage"]);
    hub.setMemberRoles(PANEL, 1, [staff.id]);
    const games = hub.createCategory(PANEL, { name: "Games", icon: "sports_esports" });
    const hidden = hub.createCategory(PANEL, { name: "Hidden", icon: "lock" });
    await hub.updateChannel(PANEL, store.channels()[0].id, { categoryId: games.id });

    const set = hub.setCategoryImage(PANEL, games.id, PNG);
    assert.equal(set.image, `/api/category-icons/${games.id}?v=1`);
    assert.equal(set.icon, "sports_esports", "the icon stays as the fallback");
    assert.equal(ben.events("categories").at(-1)!.categories[0].image, set.image);
    assert.equal(join(3, "cy").events("hello")[0].categories[0].image, set.image);
    assert.equal(readdirSync(dir).length, 1);
    const opened = hub.openCategoryImage(games.id, ben.connection);
    assert.deepEqual([opened.image.type, opened.image.size], ["image/png", PNG.length]);
    assert.ok(readFileSync(opened.path).equals(PNG));
    assert.equal(store.filesSize(), PNG.length);

    // A new upload takes a new version and the old file goes.
    const replaced = hub.setCategoryImage(PANEL, games.id, GIF);
    assert.equal(replaced.image, `/api/category-icons/${games.id}?v=2`);
    assert.deepEqual(readdirSync(dir), [hub.openCategoryImage(games.id).path.split(/[\\/]/).pop()]);
    assert.equal(hub.openCategoryImage(games.id).image.type, "image/gif");

    // What isn't a small image, or comes from someone without channel.manage, is refused.
    await refused(() => hub.setCategoryImage(PANEL, games.id, Buffer.from("<svg onload=alert(1)>")), "invalid");
    await refused(() => hub.setCategoryImage(PANEL, games.id, Buffer.alloc(0)), "invalid");
    await refused(() => hub.setCategoryImage(PANEL, games.id, Buffer.concat([PNG, Buffer.alloc(300 * 1024)])), "too_large");
    await refused(() => hub.setCategoryImage({ name: "ben", permissions: [], memberId: 2 }, games.id, PNG), "forbidden");
    await refused(() => hub.setCategoryImage(PANEL, "ca_missing", PNG), "not_found");
    assert.equal(readdirSync(dir).length, 1);

    // Only of a category the person is told of.
    hub.setCategoryImage(PANEL, hidden.id, PNG);
    await refused(() => hub.openCategoryImage(hidden.id, ben.connection), "not_found");
    assert.ok(hub.openCategoryImage(hidden.id, ana.connection));

    // Clearing removes the file and sends null; deleting the category removes its file.
    const cleared = hub.setCategoryImage(PANEL, games.id, null);
    assert.equal(cleared.image, null);
    assert.equal(ben.events("categories").at(-1)!.categories[0].image, null);
    await refused(() => hub.openCategoryImage(games.id, ben.connection), "not_found");
    assert.equal(readdirSync(dir).length, 1);
    hub.deleteCategory(PANEL, hidden.id);
    assert.deepEqual(readdirSync(dir), []);
    assert.deepEqual(store.auditLog().filter((entry) => entry.action === "category.image").map((entry) => entry.detail).reverse(),
      ["Games: set", "Games: set", "Hidden: set", "Games: removed"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("servers from before category icons keep their categories, with no image", () => {
  const dir = tempDir("migrate-category-icons");
  const file = joinPath(dir, "voice.db");
  try {
    const db = new DatabaseSync(file);
    for (const step of SCHEMA.slice(0, 9)) db.exec(step);
    db.exec(`INSERT INTO categories (id, name, icon, position, created_at) VALUES ('ca_old', 'Games', 'folder', 0, 1); PRAGMA user_version = 9;`);
    db.close();
    const store = new Store(file);
    assert.deepEqual(store.categories(), [{ id: "ca_old", name: "Games", icon: "folder", position: 0, image: null }]);
    store.setCategoryImage("ca_old", { file: "abc", type: "image/png", size: 8 });
    assert.equal(store.categories()[0].image, "/api/category-icons/ca_old?v=1");
    store.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("people known before member.list get their last sign-in as when they were last seen", () => {
  const dir = tempDir("migrate-left-at");
  const file = joinPath(dir, "voice.db");
  try {
    const db = new DatabaseSync(file);
    for (const step of SCHEMA.slice(0, 9)) db.exec(step);
    db.exec(`INSERT INTO members (id, username, first_seen, last_seen) VALUES (1, 'ana', 10, 1000), (2, 'bo', 20, 2000); PRAGMA user_version = 9;`);
    db.close();
    const store = new Store(file);
    assert.deepEqual(store.knownMembers(0, 10).map((member) => [member.userId, member.lastSeen]), [[1, 1000], [2, 2000]]);
    // Someone new has no closed connection yet.
    store.touchMember(3, "cy", null);
    assert.equal(store.knownMember(3)?.lastSeen, null);
    store.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a role change that touches more than 20 people sends one member.refresh instead of a member.known each", () => {
  const { store, hub, join, role } = setup();
  const ana = join(1, "ana");
  const crew = role("Crew", ["channel.view"]);
  const few = role("Few", ["channel.view"]);
  for (let id = 100; id < 125; id += 1) {
    store.touchMember(id, `p${id}`, null);
    hub.setMemberRoles(PANEL, id, [crew.id]);
  }
  hub.setMemberRoles(PANEL, 100, [crew.id, few.id]);
  const known = ana.events("member.known").length;
  // 25 people lose Crew at once: one frame, and apps fetch member.list again.
  hub.deleteRole(PANEL, crew.id);
  assert.deepEqual(ana.events("member.refresh"), [{ event: "member.refresh" }]);
  assert.equal(ana.events("member.known").length, known);
  // A small change is still announced person by person.
  hub.deleteRole(PANEL, few.id);
  assert.equal(ana.events("member.refresh").length, 1);
  assert.deepEqual(ana.events("member.known").slice(known).map((frame) => frame.member.userId), [100]);
});
