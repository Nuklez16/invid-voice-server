import assert from "node:assert/strict";
import { createPublicKey, randomBytes, sign, verify } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join as joinPath } from "node:path";
import { Readable } from "node:stream";
import { after as cleanUp, mock, test } from "node:test";
import { commitPairs, commitSignedBytes, parseBundle } from "../src/e2ee.ts";
import { unwrapSecret, wrapSecret } from "../src/history.ts";
import { hashPassword } from "../src/auth.ts";
import { Hub, PANEL, Refusal, type Connection, type Socket } from "../src/hub.ts";
import type { Grant, Voice, VoiceState } from "../src/livekit.ts";
import { silenceLogs } from "../src/log.ts";
import { Store } from "../src/store.ts";
import { makeCommit, makeDevice, makeSealed, type TestDevice } from "./helpers.ts";

silenceLogs(true);

type Frame = Record<string, any>;

/** The voice service, recording what the hub asks of it. */
function fakeVoice() {
  const calls: string[] = [];
  const voice = {
    state: "running" as VoiceState,
    joinToken: async (channel: { id: string }, member: { id: number }, grant: Grant) => {
      calls.push(`token ${channel.id} ${member.id}`, `grant ${channel.id} ${member.id} mic=${grant.microphone} screen=${grant.screenshare}`);
      return `token-${channel.id}-${member.id}`;
    },
    remove: async (room: string, identity: number | string) => void calls.push(`remove ${room} ${identity}`),
    setCanPublish: async (channel: { id: string }, identity: number, grant: Grant) => {
      calls.push(`publish ${channel.id} ${identity} ${grant.microphone}`, `grant ${channel.id} ${identity} mic=${grant.microphone} screen=${grant.screenshare}`);
    },
    closeRoom: async (room: string) => void calls.push(`close ${room}`),
  };
  return { voice: voice as unknown as Voice, calls, set: (state: VoiceState) => { voice.state = state; } };
}

function setup(filesDir?: string) {
  const store = new Store(":memory:");
  const { voice, calls, set } = fakeVoice();
  const hub = new Hub(store, voice, "test", filesDir);
  /** Each person's app keeps its device across reconnects. */
  const devices = new Map<number, TestDevice>();
  /** Connects someone; their app registers its device first, as a real one does, unless `device` is false. */
  const join = (id: number, username: string, options: { device?: boolean } = {}) => {
    const frames: Frame[] = [];
    const closed: number[] = [];
    const socket: Socket = { send: (data) => frames.push(JSON.parse(data)), close: (code) => closed.push(code ?? 1000) };
    const { token } = hub.createSession({ id, username, avatar: null }, undefined);
    const connection = hub.attach(token, socket) as Connection;
    assert.ok(connection, `${username} attached`);
    const device = devices.get(id) ?? makeDevice(id);
    devices.set(id, device);
    const ask = (request: Frame) => hub.handle(connection, request);
    // Registering runs synchronously inside handle.
    if (options.device !== false) void ask({ op: "device.register", bundle: device.bundle });
    const events = (name: string) => frames.filter((frame) => frame.event === name);
    /** Sends a sealed message, making the channel's first text epoch if it has none. */
    const say = async (channelId: string, extra: Frame = {}) => {
      if (store.latestEpoch(channelId) === 0) await ask({ op: "e2ee.commit", commit: makeCommit(device, "text", channelId, 1, store.eligibleDevices()) });
      return await ask({ op: "text.send", channelId, sealed: makeSealed(device, store.latestEpoch(channelId)), ...extra }) as Frame;
    };
    return { connection, frames, closed, events, token, ask, device, say };
  };
  const refused = (work: Promise<unknown>, code: string) =>
    assert.rejects(work, (error) => error instanceof Refusal && error.code === code, `expected ${code}`);
  return { store, hub, calls, setVoice: set, join, refused };
}

const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));

test("connecting gives the server's state and tells everyone who is online", () => {
  const { store, hub, join } = setup();
  const ana = join(1, "ana");
  const hello = ana.events("hello")[0];
  assert.equal(hello.server.id, store.serverId);
  assert.deepEqual(hello.channels.map((channel: Frame) => channel.name), ["Lobby", "Gaming"]);
  assert.equal(hello.channels[0].isDefault, true);
  assert.equal(hello.me.admin, false);
  assert.equal(hello.voice, "running");

  join(2, "ben");
  assert.deepEqual(ana.events("presence").at(-1)!.members.map((member: Frame) => member.username), ["ana", "ben"]);
  assert.equal(hub.info().online, 2);
  assert.equal(hub.attach("not-a-session", { send() {}, close() {} }), null);
});

test("joining a channel returns a media token and shows where people are", async () => {
  const { store, hub, calls, join, refused, setVoice } = setup();
  const [lobby, gaming] = store.channels();
  const ana = join(1, "ana");

  assert.deepEqual(await ana.ask({ op: "channel.join", channelId: lobby.id }), { channelId: lobby.id, token: `token-${lobby.id}-1` });
  assert.equal(ana.events("presence").at(-1)!.members[0].channelId, lobby.id);

  // Switching drops the old room's media connection.
  await ana.ask({ op: "channel.join", channelId: gaming.id });
  assert.ok(calls.includes(`remove ${lobby.id} 1`));

  // Media that turns up where we did not place someone is removed.
  hub.mediaJoined(gaming.id, "1");
  assert.ok(!calls.includes(`remove ${gaming.id} 1`));
  hub.mediaJoined(lobby.id, "1");
  hub.mediaJoined(lobby.id, "99");
  assert.ok(calls.includes(`remove ${lobby.id} 99`));

  await ana.ask({ op: "voice.state", muted: true, deafened: false });
  assert.equal(ana.events("presence").at(-1)!.members[0].muted, true);

  await refused(ana.ask({ op: "channel.join", channelId: "ch_missing" }), "not_found");
  setVoice("stopped");
  hub.voiceChanged("stopped");
  assert.equal(ana.connection.channelId, null);
  assert.equal(ana.events("voice").at(-1)!.voice, "stopped");
  await refused(ana.ask({ op: "channel.join", channelId: lobby.id }), "voice_offline");
});

test("text is stored per channel, paged, and only the author edits it", async () => {
  const { store, join, refused } = setup();
  const [lobby, gaming] = store.channels();
  const ana = join(1, "ana");
  const ben = join(2, "ben");

  const { message } = await ana.say(lobby.id);
  assert.equal(message.body, "");
  assert.equal(message.sealed.device, ana.device.deviceId);
  assert.equal(ben.events("message")[0].message.author.username, "ana");

  const sealed = makeSealed(ana.device, 1);
  await refused(ana.ask({ op: "text.send", channelId: lobby.id, sealed: { ...sealed, ct: "x".repeat(16 * 1024 + 4) } }), "invalid");
  await refused(ben.ask({ op: "text.edit", messageId: message.id, sealed: makeSealed(ben.device, 1) }), "forbidden");
  await refused(ben.ask({ op: "text.delete", messageId: message.id }), "forbidden");

  const edited = makeSealed(ana.device, 1);
  await ana.ask({ op: "text.edit", messageId: message.id, sealed: edited });
  assert.deepEqual(ben.events("message.updated")[0].message.sealed, edited);
  assert.ok(ben.events("message.updated")[0].message.editedAt);

  for (let index = 0; index < 60; index += 1) store.addMessage(gaming.id, 1, `line ${index}`);
  const page = await ben.ask({ op: "text.history", channelId: gaming.id }) as Frame;
  assert.equal(page.messages.length, 50);
  assert.equal(page.hasMore, true);
  assert.equal(page.messages.at(-1).body, "line 59");
  const older = await ben.ask({ op: "text.history", channelId: gaming.id, before: page.messages[0].id }) as Frame;
  assert.equal(older.messages.length, 10);
  assert.equal(older.hasMore, false);
  assert.equal((await ben.ask({ op: "text.history", channelId: lobby.id }) as Frame).messages.length, 1);

  await ana.ask({ op: "text.delete", messageId: message.id });
  const gone = ben.events("message.updated").at(-1)!.message;
  assert.equal(gone.deleted, true);
  assert.equal(gone.body, "");
  assert.equal(gone.sealed, null);

  // Flooding is refused.
  for (let index = 0; index < 7; index += 1) await ana.say(lobby.id);
  await refused(ana.say(lobby.id), "slow_down");
});

test("only an admin manages channels; a privilege key makes one, once", async () => {
  const { store, join, refused } = setup();
  const ana = join(1, "ana");
  const ben = join(2, "ben");
  const [lobby] = store.channels();

  await refused(ana.ask({ op: "channel.create", name: "Raid" }), "forbidden");
  await refused(ana.ask({ op: "member.kick", userId: 2 }), "forbidden");
  await refused(ana.ask({ op: "member.admin", userId: 1, admin: true }), "forbidden");
  await refused(ana.ask({ op: "bans.list" }), "forbidden");

  const { key } = store.createPrivilegeKey("test");
  await refused(ana.ask({ op: "key.redeem", key: "AAAAA-BBBBB-CCCCC-DDDDD" }), "invalid_key");
  await ana.ask({ op: "key.redeem", key });
  assert.equal(ana.events("me").at(-1)!.me.admin, true);
  await refused(ben.ask({ op: "key.redeem", key }), "invalid_key");

  const { channel } = await ana.ask({ op: "channel.create", name: "Raid", topic: "Tuesdays", bitrate: 96000, screenshare: false }) as Frame;
  assert.equal(channel.bitrate, 96000);
  assert.equal(channel.screenshare, false);
  assert.deepEqual(ben.events("channels").at(-1)!.channels.map((row: Frame) => row.name), ["Lobby", "Gaming", "Raid"]);
  await refused(ana.ask({ op: "channel.create", name: "Loud", bitrate: 999_000 }), "invalid");
  await refused(ana.ask({ op: "channel.create", name: "" }), "invalid");

  await ana.ask({ op: "channel.update", channelId: channel.id, name: "Raid night" });
  await ana.ask({ op: "channel.reorder", ids: [channel.id, lobby.id] });
  assert.deepEqual(store.channels().map((row) => row.name), ["Raid night", "Lobby", "Gaming"]);

  await refused(ana.ask({ op: "channel.delete", channelId: lobby.id }), "invalid");
  await ben.ask({ op: "channel.join", channelId: channel.id });
  await store.addMessage(channel.id, 2, "bye");
  await ana.ask({ op: "channel.delete", channelId: channel.id });
  assert.equal(ben.connection.channelId, null);
  assert.equal(ben.events("moved").at(-1)!.channelId, null);
  assert.equal(store.history(channel.id, null, 10).messages.length, 0);

  // An admin removes another person's message; the author is told nothing else.
  const { message } = await ben.say(lobby.id);
  await ana.ask({ op: "text.delete", messageId: message.id });
  assert.equal(store.message(message.id)!.deleted, true);
});

test("kick, move, server mute, ban and unban", async () => {
  const { store, hub, calls, join, refused } = setup();
  const [lobby, gaming] = store.channels();
  const ana = join(1, "ana");
  store.grantRole(1, "admin", "test");
  let ben = join(2, "ben");
  await ben.ask({ op: "channel.join", channelId: lobby.id });

  await ana.ask({ op: "member.move", userId: 2, channelId: gaming.id });
  assert.deepEqual(ben.events("moved").at(-1), { event: "moved", channelId: gaming.id, token: `token-${gaming.id}-2`, reason: "ana moved you to Gaming." });
  assert.equal(ben.connection.channelId, gaming.id);

  await ana.ask({ op: "member.mute", userId: 2, muted: true });
  assert.equal(ben.events("me").at(-1)!.me.serverMuted, true);
  assert.ok(calls.includes(`publish ${gaming.id} 2 false`));
  assert.equal(ana.events("presence").at(-1)!.members.find((member: Frame) => member.id === 2).serverMuted, true);

  await ana.ask({ op: "member.kick", userId: 2, reason: "afk" });
  assert.equal(ben.events("kicked")[0].reason, "afk");
  assert.deepEqual(ben.closed, [4002]);
  assert.equal(hub.online.has(2), false);
  // A kick ends the session; the old token no longer attaches.
  assert.equal(hub.attach(ben.token, { send() {}, close() {} }), null);

  ben = join(2, "ben");
  await refused(ana.ask({ op: "member.ban", userId: 1 }), "invalid");
  await ana.ask({ op: "member.ban", userId: 2, reason: "cheating" });
  assert.equal(ben.events("banned")[0].reason, "cheating");
  assert.throws(() => hub.createSession({ id: 2, username: "ben", avatar: null }, undefined), (error) => error instanceof Refusal && error.code === "banned");
  assert.equal((await ana.ask({ op: "bans.list" }) as Frame).bans[0].username, "ben");

  await ana.ask({ op: "member.unban", userId: 2 });
  join(2, "ben");
  assert.deepEqual(store.auditLog().map((entry) => entry.action).reverse(), ["member.move", "member.mute", "member.kick", "member.ban", "member.unban"]);
});

test("a server password and the user limit gate new sessions; the panel acts as admin", async () => {
  const { store, hub, join } = setup();
  const code = (work: () => unknown) => {
    try {
      work();
    } catch (error) {
      return (error as Refusal).code;
    }
    return "ok";
  };
  store.setSetting("serverPassword", hashPassword("letmein"));
  assert.equal(hub.info().passwordRequired, true);
  assert.equal(code(() => hub.createSession({ id: 1, username: "ana", avatar: null }, undefined)), "password_required");
  assert.equal(code(() => hub.createSession({ id: 1, username: "ana", avatar: null }, "nope")), "wrong_password");
  assert.equal(code(() => hub.createSession({ id: 1, username: "ana", avatar: null }, "letmein")), "ok");

  store.setSetting("serverPassword", "");
  store.setSetting("maxUsers", "1");
  const ana = join(1, "ana");
  assert.equal(code(() => hub.createSession({ id: 2, username: "ben", avatar: null }, undefined)), "full");
  // Reconnecting does not count against the limit, and from the same device replaces the old connection.
  const again = join(1, "ana");
  assert.deepEqual(ana.closed, [4001]);
  assert.deepEqual(hub.online.get(1), [again.connection]);
  hub.detach(ana.connection);
  assert.equal(hub.online.size, 1, "the replaced connection closing later changes nothing");

  const channel = hub.createChannel(PANEL, { name: "From the panel" });
  assert.equal(again.events("channels").at(-1)!.channels.at(-1).id, channel.id);
  hub.setAdmin(PANEL, 1, true);
  assert.equal(again.events("me").at(-1)!.me.admin, true);
});

test("client info shows connection time, idle time, ping and the app's own media figures", async () => {
  const { hub, join, refused } = setup();
  const ana = join(1, "ana");
  const ben = join(2, "ben");
  const lobby = ana.events("hello")[0].channels[0].id;

  let { info } = await ana.ask({ op: "member.info", userId: 2 }) as Frame;
  assert.equal(info.username, "ben");
  assert.equal(info.ping, null);
  assert.equal(info.stats, null);
  assert.equal(info.channelId, null);
  assert.ok(info.connectedMs >= 0 && info.idleMs >= 0);

  hub.pinged(ben.connection, 23.6);
  await ben.ask({ op: "channel.join", channelId: lobby });
  await ben.ask({ op: "stats.report", bytesSent: 5000, bytesReceived: 9000, rateSent: 800, rateReceived: 1200, lossSent: 0.5, lossReceived: 250, voiceBitrate: 96000 });
  ({ info } = await ana.ask({ op: "member.info", userId: 2 }) as Frame);
  assert.equal(info.ping, 24);
  assert.equal(info.channelId, lobby);
  assert.equal(info.stats.bytesSent, 5000);
  assert.equal(info.stats.rateReceived, 1200);
  assert.equal(info.stats.lossReceived, 100, "a loss is a percentage");
  assert.equal(info.stats.voiceBitrate, 96000);

  // Reports are the app's housekeeping; only what the person does resets idle.
  ben.connection.activeAt -= 60_000;
  await ben.ask({ op: "stats.report" });
  assert.ok(((await ana.ask({ op: "member.info", userId: 2 })) as Frame).info.idleMs >= 60_000);
  await ben.ask({ op: "activity" });
  assert.ok(((await ana.ask({ op: "member.info", userId: 2 })) as Frame).info.idleMs < 5_000);

  hub.detach(ben.connection);
  await refused(ana.ask({ op: "member.info", userId: 2 }), "not_found");
});

test("channel files: upload, list, limits, and who may delete", async () => {
  const dir = mkdtempSync(joinPath(tmpdir(), "invid-voice-files-"));
  try {
    const { store, hub, join, refused } = setup(dir);
    const ana = join(1, "ana");
    const ben = join(2, "ben");
    const lobby = ana.events("hello")[0].channels[0].id;
    assert.equal(ana.events("hello")[0].limits.file.enabled, true);
    const upload = (who: typeof ana, name: string, body: string, size = Buffer.byteLength(body), channelId: string = lobby) =>
      hub.addFile(who.connection, channelId, name, size, Readable.from([Buffer.from(body)]));

    const file = await upload(ana, "..\\..\\secret/../demo: round 14?.dem", "demo bytes");
    assert.equal(file.name, "demo round 14.dem", "a name is only ever a name");
    assert.equal(ben.events("files").at(-1)!.channelId, lobby);
    const listed = await ben.ask({ op: "files.list", channelId: lobby }) as Frame;
    assert.deepEqual(listed.files.map((item: Frame) => [item.name, item.size, item.uploader.username]), [["demo round 14.dem", 10, "ana"]]);
    assert.deepEqual(readdirSync(dir), [file.id], "stored by id, not by name");

    const opened = hub.openFile(file.id);
    let read = "";
    for await (const chunk of opened.stream) read += chunk;
    assert.equal(read, "demo bytes");
    assert.equal(hub.sessionConnection(ben.token), ben.connection);
    assert.throws(() => hub.sessionConnection("nope"), (error) => error instanceof Refusal && error.code === "signed_out");
    assert.throws(() => hub.openFile("../voice.db"), (error) => error instanceof Refusal && error.code === "not_found");

    // A body that does not match its stated size leaves nothing behind.
    await refused(upload(ben, "short.bin", "abc", 10), "invalid");
    await refused(upload(ben, "long.bin", "abcdefghij", 3), "invalid");
    await refused(upload(ben, "empty.bin", "", 0), "invalid");
    await refused(upload(ben, "x.bin", "abc", 3, "nope"), "not_found");
    assert.deepEqual(readdirSync(dir), [file.id]);

    store.setSetting("maxFileMb", "1");
    await refused(upload(ben, "big.bin", "abc", 2 * 1024 * 1024), "too_large");
    store.setSetting("filesQuotaMb", "1");
    await refused(upload(ben, "over.bin", "abc", 1024 * 1024), "full");

    // Only the uploader or an admin deletes.
    await refused(ben.ask({ op: "file.delete", fileId: file.id }), "forbidden");
    hub.setAdmin(PANEL, 2, true);
    await ben.ask({ op: "file.delete", fileId: file.id });
    assert.deepEqual(readdirSync(dir), []);
    assert.deepEqual((await ana.ask({ op: "files.list", channelId: lobby }) as Frame).files, []);

    // A deleted channel takes its files with it.
    const channel = hub.createChannel(PANEL, { name: "Demos" });
    const kept = await upload(ana, "a.txt", "hello", 5, channel.id);
    assert.ok(existsSync(joinPath(dir, kept.id)));
    await hub.deleteChannel(PANEL, channel.id);
    assert.deepEqual(readdirSync(dir), []);

    store.setSetting("maxFileMb", "0");
    await refused(upload(ana, "off.txt", "hello"), "files_off");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("away, typing and connection quality reach the others", async () => {
  const { hub, join, refused } = setup();
  const ana = join(1, "ana");
  const ben = join(2, "ben");
  const lobby = ana.events("hello")[0].channels[0].id;
  assert.deepEqual(ana.events("quality").at(-1)!.members.map((entry: Frame) => entry.id).sort(), [1]);

  await ben.ask({ op: "voice.state", muted: false, deafened: false, away: true, awayMessage: "  making dinner  " });
  const bens = ana.events("presence").at(-1)!.members.find((member: Frame) => member.id === 2);
  assert.equal(bens.away, true);
  assert.equal(bens.awayMessage, "making dinner");
  // Saying you are away is not activity.
  ben.connection.activeAt -= 60_000;
  await ben.ask({ op: "voice.state", muted: false, deafened: false, away: true, awayMessage: "" });
  assert.ok(hub.memberInfo(2).idleMs >= 60_000);
  await ben.ask({ op: "voice.state", muted: false, deafened: false, away: false, awayMessage: "ignored" });
  assert.equal(ana.events("presence").at(-1)!.members.find((member: Frame) => member.id === 2).awayMessage, "");

  // Typing reaches everyone else, not the typist nor their other devices, and at most every two seconds.
  const bensPhone = join(2, "ben", { device: false });
  await ben.ask({ op: "typing", channelId: lobby });
  await ben.ask({ op: "typing", channelId: lobby });
  assert.deepEqual(ana.events("typing").map((frame) => [frame.channelId, frame.userId]), [[lobby, 2]]);
  assert.equal(ben.events("typing").length, 0);
  assert.equal(bensPhone.events("typing").length, 0);
  hub.detach(bensPhone.connection);
  // Sending a message ends it, so the next keystroke is passed on at once.
  await ben.say(lobby);
  await ben.ask({ op: "typing", channelId: lobby });
  assert.equal(ana.events("typing").length, 2);
  await refused(ben.ask({ op: "typing", channelId: "nope" }), "not_found");

  hub.pinged(ben.connection, 31);
  await ben.ask({ op: "channel.join", channelId: lobby });
  await ben.ask({ op: "stats.report", lossSent: 1.24, lossReceived: 4.56 });
  assert.deepEqual(hub.quality().find((entry) => entry.id === 2), { id: 2, ping: 31, loss: 4.6 });
  assert.equal(hub.quality().find((entry) => entry.id === 1)!.loss, null);
});

const PNG = Buffer.from("89504e470d0a1a0a0000000d49484452", "hex");

test("chat attachments are opaque ciphertext limited by declared kind, sent with a message, and cleared with it", async () => {
  const dir = mkdtempSync(joinPath(tmpdir(), "invid-voice-attach-"));
  try {
    const { store, hub, join, refused } = setup(dir);
    const ana = join(1, "ana");
    const ben = join(2, "ben");
    const lobby = ana.events("hello")[0].channels[0].id;
    assert.deepEqual(ana.events("hello")[0].limits.attachments, { image: 10 * 1048576, video: 50 * 1048576, audio: 20 * 1048576 });
    const upload = (who: typeof ana, kind: unknown, bytes: Buffer, channelId: string = lobby) =>
      hub.addAttachment(who.connection, channelId, kind, bytes.length, Readable.from([bytes]));

    // Ciphertext: nothing to sniff, so any bytes are taken; the declared kind sets the limit.
    const image = await upload(ana, "image", Buffer.from("not an image, just ciphertext"));
    assert.deepEqual([image.kind, image.type, image.name], ["image", "application/octet-stream", "attachment"]);
    const sound = await upload(ana, "audio", Buffer.alloc(100, 1));
    const video = await upload(ana, "video", Buffer.alloc(100, 2));
    await refused(upload(ana, "text/html", Buffer.from("<html>")), "invalid");
    await refused(upload(ana, undefined, Buffer.from("x")), "invalid");
    assert.equal(readdirSync(dir).length, 3);

    // Someone else's attachment cannot be sent, nor one meant for another channel.
    await refused(ben.say(lobby, { attachmentIds: [image.id] }), "invalid");
    // In the order sent, not the order uploaded.
    const { message } = await ana.say(lobby, { attachmentIds: [sound.id, image.id] });
    assert.equal(message.body, "");
    assert.deepEqual(message.attachments.map((item: Frame) => item.id), [sound.id, image.id]);
    assert.deepEqual(ben.events("message").at(-1)!.message.attachments.map((item: Frame) => item.kind), ["audio", "image"]);
    assert.deepEqual((await ben.ask({ op: "text.history", channelId: lobby }) as Frame).messages.at(-1).attachments.length, 2);
    // Sent once only, and never without sealed text carrying its key.
    await refused(ana.say(lobby, { attachmentIds: [image.id] }), "invalid");
    await refused(ana.ask({ op: "text.send", channelId: lobby, attachmentIds: [video.id] }), "invalid");
    assert.equal(hub.openAttachment(image.id).attachment.type, "application/octet-stream");

    // Limits come from the panel's settings, by the kind declared; 0 refuses that kind.
    store.setSetting("maxVideoMb", "0");
    await refused(upload(ana, "video", Buffer.alloc(10)), "files_off");
    store.setSetting("maxImageMb", "1");
    await refused(hub.addAttachment(ana.connection, lobby, "image", 2 * 1048576, Readable.from([PNG])), "too_large");
    // The same bytes declared as audio fall under the sound limit instead.
    store.setSetting("maxAudioMb", "3");
    const big = await upload(ana, "audio", Buffer.alloc(2 * 1048576));
    assert.equal(big.kind, "audio");

    // Deleting the message deletes what it carried.
    await ana.ask({ op: "text.delete", messageId: message.id });
    assert.deepEqual(readdirSync(dir).sort(), [video.id, big.id].sort(), "only the unsent ones are left");
    assert.throws(() => hub.openAttachment(image.id), (error) => error instanceof Refusal && error.code === "not_found");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("custom emoji are added and removed from the panel and announced", () => {
  const dir = mkdtempSync(joinPath(tmpdir(), "invid-voice-emoji-"));
  try {
    const { hub, join } = setup(dir);
    const ana = join(1, "ana");
    const code = (work: () => unknown) => {
      try {
        work();
      } catch (error) {
        return (error as Refusal).code;
      }
      return "ok";
    };
    const emoji = hub.addEmoji(PANEL, ":GG:", PNG);
    assert.equal(emoji.name, "gg");
    assert.deepEqual(ana.events("emojis").at(-1)!.emojis, [{ id: emoji.id, name: "gg" }]);
    assert.deepEqual(join(2, "ben").events("hello")[0].emojis, [{ id: emoji.id, name: "gg" }]);
    assert.equal(code(() => hub.addEmoji(PANEL, "gg", PNG)), "invalid", "names are unique");
    assert.equal(code(() => hub.addEmoji(PANEL, "bad name!", PNG)), "invalid");
    assert.equal(code(() => hub.addEmoji(PANEL, "text", Buffer.from("not an image"))), "invalid");
    assert.equal(code(() => hub.addEmoji(PANEL, "huge", Buffer.concat([PNG, Buffer.alloc(300 * 1024)]))), "too_large");
    assert.equal(code(() => hub.addEmoji({ name: "ana", permissions: [], memberId: 1 }, "mine", PNG)), "forbidden");
    assert.equal(hub.openEmoji(emoji.id).emoji.type, "image/png");
    hub.deleteEmoji(PANEL, emoji.id);
    assert.deepEqual(ana.events("emojis").at(-1)!.emojis, []);
    assert.deepEqual(readdirSync(dir), []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("replies carry what they answer, and reactions gather by emoji", async () => {
  const dir = mkdtempSync(joinPath(tmpdir(), "invid-voice-react-"));
  cleanUp(() => rmSync(dir, { recursive: true, force: true }));
  const { hub, join, refused } = setup(dir);
  const ana = join(1, "ana");
  const ben = join(2, "ben");
  const lobby = ana.events("hello")[0].channels[0].id;
  hub.addEmoji(PANEL, "pog", PNG);

  const { message: question } = await ana.say(lobby);
  assert.equal(question.replyTo, null);
  assert.deepEqual(question.reactions, []);
  const { message: answer } = await ben.say(lobby, { replyTo: question.id });
  // The quote is the original's sealed text, for the app to decrypt.
  assert.deepEqual(answer.replyTo, { id: question.id, author: { id: 1, username: "ana" }, body: "", sealed: question.sealed, deleted: false, attachments: 0 });
  await refused(ben.say(lobby, { replyTo: 9999 }), "not_found");

  // Reactions: one each per emoji, grouped, in the order first given.
  await ben.ask({ op: "reaction.add", messageId: question.id, emoji: "👍" });
  await ana.ask({ op: "reaction.add", messageId: question.id, emoji: ":pog:" });
  await ana.ask({ op: "reaction.add", messageId: question.id, emoji: "👍" });
  await ana.ask({ op: "reaction.add", messageId: question.id, emoji: "👍" });
  await ben.ask({ op: "reaction.add", messageId: question.id, emoji: "👍🏽" });
  await ben.ask({ op: "reaction.add", messageId: question.id, emoji: "🏳️‍🌈" });
  const updated = ana.events("message.updated").at(-1)!.message;
  assert.deepEqual(updated.reactions, [
    { emoji: "👍", userIds: [2, 1] },
    { emoji: ":pog:", userIds: [1] },
    { emoji: "👍🏽", userIds: [2] },
    { emoji: "🏳️‍🌈", userIds: [2] },
  ]);
  await ana.ask({ op: "reaction.remove", messageId: question.id, emoji: "👍" });
  assert.deepEqual(ben.events("message.updated").at(-1)!.message.reactions[0], { emoji: "👍", userIds: [2] });
  // Only emoji: not text, not an unknown server emoji.
  await refused(ben.ask({ op: "reaction.add", messageId: question.id, emoji: "lol" }), "invalid");
  await refused(ben.ask({ op: "reaction.add", messageId: question.id, emoji: ":nope:" }), "invalid");
  await refused(ben.ask({ op: "reaction.add", messageId: question.id, emoji: "👍 👍" }), "invalid");
  // History carries both.
  const history = (await ben.ask({ op: "text.history", channelId: lobby }) as Frame).messages;
  assert.equal(history.at(-1).replyTo.id, question.id);
  assert.equal(history.at(-2).reactions.length, 4);

  // An edit shows in the reply; a deleted original reads as deleted, and its reactions go.
  const edited = makeSealed(ana.device, 1);
  await ana.ask({ op: "text.edit", messageId: question.id, sealed: edited });
  assert.deepEqual((await ben.ask({ op: "text.history", channelId: lobby }) as Frame).messages.at(-1).replyTo.sealed, edited);
  await ana.ask({ op: "text.delete", messageId: question.id });
  const after = (await ben.ask({ op: "text.history", channelId: lobby }) as Frame).messages;
  assert.deepEqual(after.at(-1).replyTo, { id: question.id, author: { id: 1, username: "ana" }, body: "", sealed: null, deleted: true, attachments: 0 });
  assert.deepEqual(after.at(-2).reactions, []);
  await refused(ben.ask({ op: "reaction.add", messageId: question.id, emoji: "👍" }), "not_found");
});

test("a message gathers at most 20 different reactions", async () => {
  const { join, refused } = setup();
  const ana = join(1, "ana");
  const lobby = ana.events("hello")[0].channels[0].id;
  const { message } = await ana.say(lobby);
  const emoji = [..."😀😁😂🤣😃😄😅😆😉😊😋😎😍😘🥰😗😙😚🙂🤗🤩"];
  for (const one of emoji.slice(0, 20)) {
    ana.connection.reacted = [];
    await ana.ask({ op: "reaction.add", messageId: message.id, emoji: one });
  }
  ana.connection.reacted = [];
  await refused(ana.ask({ op: "reaction.add", messageId: message.id, emoji: emoji[20] }), "full");
  // One already there can still be added to.
  await ana.ask({ op: "reaction.remove", messageId: message.id, emoji: emoji[0] });
  await ana.ask({ op: "reaction.add", messageId: message.id, emoji: emoji[0] });
});

test("text channels chat like any channel but nobody joins or is moved into them", async () => {
  const dir = mkdtempSync(joinPath(tmpdir(), "invid-voice-text-"));
  try {
    const { store, hub, join, refused } = setup(dir);
    const ana = join(1, "ana");
    store.grantRole(1, "admin", "test");
    const ben = join(2, "ben");
    const [lobby] = store.channels();
    assert.equal(ana.events("hello")[0].channels[0].kind, "voice");

    const { channel } = await ana.ask({ op: "channel.create", name: "general", kind: "text", topic: "Say hi" }) as Frame;
    assert.equal(channel.kind, "text");
    assert.equal(ben.events("channels").at(-1)!.channels.find((row: Frame) => row.id === channel.id).kind, "text");
    assert.equal((await ana.ask({ op: "channel.create", name: "Squad" }) as Frame).channel.kind, "voice");
    await refused(ana.ask({ op: "channel.create", name: "Odd", kind: "video" }), "invalid");

    // A channel keeps its kind, and people land in the default, so that must be voice.
    await refused(ana.ask({ op: "channel.update", channelId: channel.id, kind: "voice" }), "invalid");
    await refused(ana.ask({ op: "channel.update", channelId: lobby.id, kind: "text" }), "invalid");
    await refused(ana.ask({ op: "channel.update", channelId: channel.id, isDefault: true }), "invalid");
    await ana.ask({ op: "channel.update", channelId: channel.id, name: "chat", kind: "text" });
    assert.equal(store.channel(channel.id)!.name, "chat");
    assert.equal(store.channel(lobby.id)!.isDefault, true);

    await refused(ben.ask({ op: "channel.join", channelId: channel.id }), "invalid");
    await ben.ask({ op: "channel.join", channelId: lobby.id });
    await refused(ana.ask({ op: "member.move", userId: 2, channelId: channel.id }), "invalid");
    assert.equal(ben.connection.channelId, lobby.id);

    // Chat, typing, reactions, attachments and files are the same as in a voice channel.
    await ben.ask({ op: "typing", channelId: channel.id });
    assert.equal(ana.events("typing").at(-1)!.channelId, channel.id);
    const image = await hub.addAttachment(ana.connection, channel.id, "image", PNG.length + 10, Readable.from([Buffer.concat([PNG, Buffer.alloc(10)])]));
    const { message } = await ana.say(channel.id, { attachmentIds: [image.id] });
    assert.equal(ben.events("message").at(-1)!.message.channelId, channel.id);
    await ben.ask({ op: "reaction.add", messageId: message.id, emoji: "👍" });
    assert.deepEqual(store.message(message.id)!.reactions, [{ emoji: "👍", userIds: [2] }]);
    assert.equal(((await ben.ask({ op: "text.history", channelId: channel.id })) as Frame).messages.length, 1);
    const file = await hub.addFile(ben.connection, channel.id, "notes.txt", 5, Readable.from([Buffer.from("notes")]));
    assert.deepEqual(((await ana.ask({ op: "files.list", channelId: channel.id })) as Frame).files.map((row: Frame) => row.id), [file.id]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// End-to-end encryption: the server as a delivery service (docs/e2ee.md)

const randomB64 = (bytes: number) => randomBytes(bytes).toString("base64url");

/** Checks a delivered (possibly trimmed) commit's signature as an app does, from its pairs. */
function signedBy(commit: Frame, ed25519: string): boolean {
  const data = commitSignedBytes({ scope: commit.scope, channelId: commit.channelId, epoch: commit.epoch, sender: commit.sender, createdAt: commit.createdAt, pairs: commit.pairs });
  return verify(null, data, createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: ed25519 }, format: "jwk" }), Buffer.from(commit.sig, "base64url"));
}

/** A commit whose wraps really carry `secret`, so the history device can open its own. */
function realCommit(sender: TestDevice, channelId: string, epoch: number, secret: Buffer, recipients: Frame[]) {
  const wraps = recipients.map((bundle) => wrapSecret(secret, bundle as never, { scope: "text", channelId, epoch, sender: sender.deviceId }));
  const header = { scope: "text" as const, channelId, epoch, sender: sender.deviceId, createdAt: Date.now(), pairs: commitPairs(wraps) };
  return { ...header, wraps, sig: sign(null, commitSignedBytes(header), sender.privateKey).toString("base64url") };
}

test("device bundles are checked and signed, limited to ten a person, and shared with everyone", async () => {
  const { store, hub, join, refused } = setup();
  const ana = join(1, "ana");
  const ben = join(2, "ben", { device: false });
  assert.deepEqual(ben.events("hello")[0].devices.map((bundle: Frame) => bundle.deviceId), [ana.device.deviceId]);
  assert.equal(ben.events("hello")[0].history, null);
  const register = (bundle: Frame) => ben.ask({ op: "device.register", bundle });

  await refused(register(makeDevice(1).bundle), "forbidden");
  await refused(register({ ...makeDevice(2).bundle, sig: makeDevice(2).bundle.sig }), "invalid");
  await refused(register({ ...makeDevice(2).bundle, createdAt: 5 }), "invalid");
  await refused(register(makeDevice(2, { x25519: randomB64(31) }).bundle), "invalid");
  await refused(register(makeDevice(2, { mlkem: randomB64(1183) }).bundle), "invalid");
  await refused(register(makeDevice(2, { deviceId: randomB64(15) }).bundle), "invalid");
  await refused(register(makeDevice(2, { deviceId: `${randomB64(15)}A=` }).bundle), "invalid");
  await refused(register(makeDevice(2, { v: 2 }).bundle), "invalid");
  await refused(register(makeDevice(2, { deviceId: ana.device.deviceId }).bundle), "forbidden");
  await refused(register(undefined as never), "invalid");

  const first = makeDevice(2);
  await register({ ...first.bundle, extra: "dropped" });
  assert.equal(ben.connection.deviceId, first.deviceId);
  const shared = ana.events("devices").at(-1)!.devices;
  assert.deepEqual(shared.map((bundle: Frame) => bundle.deviceId), [ana.device.deviceId, first.deviceId]);
  assert.equal(shared[1].extra, undefined, "only the contract's fields are kept");
  await register(first.bundle);

  for (let index = 0; index < 9; index += 1) await register(makeDevice(2).bundle);
  assert.equal(store.devicesOf(2).length, 10);
  await refused(register(makeDevice(2).bundle), "full");
  await register(first.bundle);

  // A banned person's devices are nobody's recipients any more.
  hub.ban(PANEL, 2, "");
  assert.deepEqual(ana.events("devices").at(-1)!.devices.map((bundle: Frame) => bundle.deviceId), [ana.device.deviceId]);
});

test("text commits: a new epoch is latest + 1, shares fill gaps, each device gets only its own wrap, signatures are checked", async () => {
  const { store, join, refused } = setup();
  const lobby = store.channels()[0].id;
  const ana = join(1, "ana");
  const ben = join(2, "ben");
  const cy = join(3, "cy");
  const commit = (who: typeof ana, epoch: number, recipients: string[], share = false) =>
    who.ask({ op: "e2ee.commit", commit: { ...makeCommit(who.device, "text", lobby, epoch, recipients), ...(share ? { share } : {}) } }) as Promise<Frame>;
  const ids = (...people: (typeof ana)[]) => people.map((person) => person.device.deviceId);

  await refused(commit(ana, 2, ids(ben)), "stale");
  assert.deepEqual(await commit(ana, 1, ids(ana, ben)), { created: true, stored: ids(ana, ben) });
  const delivered = ben.events("e2ee.commit").at(-1)!.commit;
  assert.deepEqual(delivered.wraps.map((wrap: Frame) => wrap.device), ids(ben));
  assert.equal(delivered.pairs.length, 2, "every pair, so the trimmed commit still verifies");
  assert.ok(signedBy(delivered, ana.device.bundle.ed25519 as string));
  assert.equal(ana.events("e2ee.commit").length, 1);
  assert.equal(cy.events("e2ee.commit").length, 0, "not a recipient");

  // A second "new epoch 1" lost the race: dropped, so its different secret reaches nobody.
  assert.deepEqual(await commit(ben, 1, ids(cy, ana)), { created: false, stored: [] });
  assert.equal(cy.events("e2ee.commit").length, 0);
  // A share of an existing epoch: only devices without a wrap get one.
  assert.deepEqual(await commit(ben, 1, ids(cy, ana), true), { created: false, stored: ids(cy) });
  assert.equal(cy.events("e2ee.commit").length, 1);
  assert.equal(ana.events("e2ee.commit").length, 1, "ana already held epoch 1");
  assert.deepEqual(await commit(ben, 1, ids(cy), true), { created: false, stored: [] });
  assert.equal(cy.events("e2ee.commit").length, 1);

  assert.equal((await commit(cy, 2, ids(ana, ben, cy))).created, true);
  await refused(commit(ana, 4, ids(ana)), "stale");
  assert.equal(store.latestEpoch(lobby), 2);

  // Tampering is refused: the signature, a wrap against its signed hash, the pairs' order.
  const good = makeCommit(ana.device, "text", lobby, 3, ids(ana, ben));
  await refused(ana.ask({ op: "e2ee.commit", commit: { ...good, createdAt: good.createdAt + 1 } }), "invalid");
  await refused(ana.ask({ op: "e2ee.commit", commit: { ...good, wraps: [{ ...good.wraps[0], ct: randomB64(48) }, good.wraps[1]] } }), "invalid");
  await refused(ana.ask({ op: "e2ee.commit", commit: { ...good, pairs: [...good.pairs].reverse() } }), "invalid");
  await refused(ana.ask({ op: "e2ee.commit", commit: { ...good, pairs: undefined } }), "invalid");
  await refused(ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", lobby, 3, [...ids(ana), randomB64(16)]) }), "invalid");
  // Only one's own device sends, and only to channels that exist.
  await refused(ana.ask({ op: "e2ee.commit", commit: makeCommit(ben.device, "text", lobby, 3, ids(ana)) }), "invalid");
  await refused(ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", "ch_nope", 1, ids(ana)) }), "not_found");
  await ana.ask({ op: "e2ee.commit", commit: good });
  assert.equal(store.latestEpoch(lobby), 3);
});

test("e2ee.keys returns the epochs a device holds and asks online holders to share the rest, at most every 30 seconds", async () => {
  const { store, join, refused } = setup();
  const lobby = store.channels()[0].id;
  const ana = join(1, "ana");
  const ben = join(2, "ben");
  await ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", lobby, 1, [ana.device.deviceId, ben.device.deviceId]) });
  await ben.ask({ op: "e2ee.commit", commit: makeCommit(ben.device, "text", lobby, 2, [ana.device.deviceId, ben.device.deviceId]) });

  const mine = await ana.ask({ op: "e2ee.keys", channelId: lobby }) as Frame;
  assert.equal(mine.latest, 2);
  assert.deepEqual(mine.epochs.map((commit: Frame) => [commit.epoch, commit.wraps.length, commit.wraps[0].device]), [[1, 1, ana.device.deviceId], [2, 1, ana.device.deviceId]]);
  assert.ok(signedBy(mine.epochs[1], ben.device.bundle.ed25519 as string));
  assert.equal(ben.events("e2ee.need").length, 0, "nothing missing, nobody asked");

  const dan = join(4, "dan");
  const empty = await dan.ask({ op: "e2ee.keys", channelId: lobby }) as Frame;
  assert.deepEqual([empty.latest, empty.epochs], [2, []]);
  assert.deepEqual(ana.events("e2ee.need").at(-1), { event: "e2ee.need", channelId: lobby, device: dan.device.deviceId, epochs: [1, 2] });
  assert.equal(ben.events("e2ee.need").length, 1);
  assert.equal(dan.events("e2ee.need").length, 0);
  await dan.ask({ op: "e2ee.keys", channelId: lobby });
  assert.equal(ana.events("e2ee.need").length, 1, "rate limited");

  // Ben answers for epoch 1; dan now holds it, signed by ben.
  await ben.ask({ op: "e2ee.commit", commit: { ...makeCommit(ben.device, "text", lobby, 1, [dan.device.deviceId]), share: true } });
  const after = await dan.ask({ op: "e2ee.keys", channelId: lobby }) as Frame;
  assert.deepEqual(after.epochs.map((commit: Frame) => [commit.epoch, commit.sender]), [[1, ben.device.deviceId]]);

  const nobody = join(5, "eve", { device: false });
  await refused(nobody.ask({ op: "e2ee.keys", channelId: lobby }), "invalid");
});

test("voice keys: the longest-present device is asked after changes settle, only it may commit, and only to people inside", async () => {
  const { store, hub, join, refused } = setup();
  hub.voiceRekeyMs = 20;
  const [lobby, gaming] = store.channels();
  const ana = join(1, "ana");
  const ben = join(2, "ben");
  const cy = join(3, "cy");
  const dan = join(4, "dan");
  const rekeys = (who: typeof ana) => who.events("e2ee.rekey");
  const voice = (who: typeof ana, epoch: number, people: (typeof ana)[]) =>
    who.ask({ op: "e2ee.commit", commit: makeCommit(who.device, "voice", lobby.id, epoch, people.map((person) => person.device.deviceId)) });

  await ana.ask({ op: "channel.join", channelId: lobby.id });
  await sleep(60);
  assert.deepEqual(rekeys(ana), [{ event: "e2ee.rekey", scope: "voice", channelId: lobby.id, epoch: 1, devices: [ana.device.deviceId] }]);

  // A burst of joins is one rekey, still to ana, the longest present.
  await ben.ask({ op: "channel.join", channelId: lobby.id });
  await cy.ask({ op: "channel.join", channelId: lobby.id });
  await sleep(60);
  assert.equal(rekeys(ana).length, 2);
  assert.deepEqual(rekeys(ana).at(-1)!.devices, [ana, ben, cy].map((person) => person.device.deviceId));
  assert.equal(rekeys(ben).length + rekeys(cy).length, 0);

  await refused(voice(ben, 1, [ana, ben, cy]), "stale");
  await refused(voice(ana, 1, [ana, dan]), "invalid");
  await refused(voice(ana, 2, [ana, ben, cy]), "stale");
  await voice(ana, 1, [ana, ben, cy]);
  assert.deepEqual(ben.events("e2ee.commit").at(-1)!.commit.wraps.map((wrap: Frame) => wrap.device), [ben.device.deviceId]);
  assert.equal(ben.events("e2ee.commit").at(-1)!.commit.scope, "voice");
  assert.equal(dan.events("e2ee.commit").length, 0);
  await refused(dan.ask({ op: "e2ee.commit", commit: makeCommit(dan.device, "voice", lobby.id, 2, [dan.device.deviceId]) }), "invalid");
  await refused(dan.ask({ op: "e2ee.commit", commit: makeCommit(dan.device, "voice", "ch_nope", 1, [dan.device.deviceId]) }), "not_found");

  // Ana leaves: ben, next longest present, is asked for epoch 2 for those left.
  await ana.ask({ op: "channel.leave" });
  await sleep(60);
  assert.deepEqual(rekeys(ben).at(-1), { event: "e2ee.rekey", scope: "voice", channelId: lobby.id, epoch: 2, devices: [ben, cy].map((person) => person.device.deviceId) });
  // Ben moves away before answering: cy is asked instead; gaming asks ben for its own epoch 1.
  await ben.ask({ op: "channel.join", channelId: gaming.id });
  await sleep(60);
  assert.deepEqual([rekeys(cy).at(-1)!.epoch, rekeys(cy).at(-1)!.devices], [2, [cy.device.deviceId]]);
  assert.deepEqual([rekeys(ben).at(-1)!.channelId, rekeys(ben).at(-1)!.epoch], [gaming.id, 1]);

  // A disconnect counts, and an empty channel forgets its voice key.
  hub.detach(cy.connection, 1006);
  await sleep(60);
  await dan.ask({ op: "channel.join", channelId: lobby.id });
  await sleep(60);
  assert.deepEqual([rekeys(dan).at(-1)!.epoch, rekeys(dan).at(-1)!.devices], [1, [dan.device.deviceId]]);
});

test("a ban asks the longest-connected device for a new text epoch without the banned person, and asks the next if it leaves", async () => {
  const { store, hub, join, refused } = setup();
  const [lobby, gaming] = store.channels();
  const ana = join(1, "ana");
  store.grantRole(1, "admin", "test");
  const ben = join(2, "ben");
  const cy = join(3, "cy");
  const all = [ana, ben, cy].map((person) => person.device.deviceId);
  await ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", lobby.id, 1, all) });

  await ana.ask({ op: "member.ban", userId: 3, reason: "" });
  // Only channels that have text keys; gaming has none.
  assert.deepEqual(ana.events("e2ee.rekey"), [{ event: "e2ee.rekey", scope: "text", channelId: lobby.id, epoch: 2, devices: all.slice(0, 2) }]);
  assert.equal(ben.events("e2ee.rekey").length, 0);
  assert.ok(!ana.events("e2ee.rekey").some((frame) => frame.channelId === gaming.id));
  await refused(ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", lobby.id, 2, all) }), "invalid");

  // Ana drops before committing: ben is asked.
  hub.detach(ana.connection, 1006);
  assert.deepEqual(ben.events("e2ee.rekey").at(-1)!.epoch, 2);
  await ben.ask({ op: "e2ee.commit", commit: makeCommit(ben.device, "text", lobby.id, 2, all.slice(0, 2)) });
  // Done: nobody else is asked when ben leaves.
  const dan = join(4, "dan");
  hub.detach(ben.connection, 1000);
  assert.equal(dan.events("e2ee.rekey").length, 0);

  // A kick asks too.
  store.grantRole(4, "admin", "test");
  const eve = join(5, "eve");
  await dan.ask({ op: "member.kick", userId: 5 });
  assert.equal(dan.events("e2ee.rekey").at(-1)!.epoch, 3);
  assert.equal(eve.closed.length, 1);
});

test("a kick rekey leaves out the kicked person's devices, and new wraps for them are withheld until they reconnect", async () => {
  const { store, hub, join } = setup();
  const [lobby] = store.channels();
  const ana = join(1, "ana");
  store.grantRole(1, "admin", "test");
  const ben = join(2, "ben");
  const cy = join(3, "cy");
  const all = [ana, ben, cy].map((person) => person.device.deviceId);
  await ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", lobby.id, 1, all) });

  await ana.ask({ op: "member.kick", userId: 3 });
  assert.deepEqual(ana.events("e2ee.rekey").at(-1), { event: "e2ee.rekey", scope: "text", channelId: lobby.id, epoch: 2, devices: all.slice(0, 2) });
  // Kicked, not banned: still listed, so an app whose view lags may wrap for them; that wrap is not kept.
  assert.ok(store.deviceBundles().some((bundle) => bundle.deviceId === cy.device.deviceId));
  assert.deepEqual(await ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", lobby.id, 2, all) }), { created: true, stored: all.slice(0, 2) });
  // A rotation while they are away leaves them out too.
  assert.deepEqual((await ben.ask({ op: "e2ee.commit", commit: makeCommit(ben.device, "text", lobby.id, 3, all) }) as Frame).stored, all.slice(0, 2));
  assert.deepEqual(store.epochsFor(lobby.id, cy.device.deviceId).map((commit) => commit.epoch), [1]);

  // Back again: the members are asked to share what they missed, and new epochs include them.
  const back = join(3, "cy");
  const keys = await back.ask({ op: "e2ee.keys", channelId: lobby.id }) as Frame;
  assert.deepEqual(keys.epochs.map((commit: Frame) => commit.epoch), [1]);
  assert.deepEqual(ana.events("e2ee.need").at(-1), { event: "e2ee.need", channelId: lobby.id, device: cy.device.deviceId, epochs: [2, 3] });
  assert.deepEqual((await ben.ask({ op: "e2ee.commit", commit: { ...makeCommit(ben.device, "text", lobby.id, 3, [cy.device.deviceId]), share: true } }) as Frame).stored, [cy.device.deviceId]);
  assert.deepEqual((await ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", lobby.id, 4, all) }) as Frame).stored, all);
  hub.detach(back.connection, 1000);
});

test("device.remove: your own other devices, or anyone's offline device as an admin; it loses its wraps and a text rekey follows", async () => {
  const { store, join, refused } = setup();
  const [lobby] = store.channels();
  const ana = join(1, "ana");
  const ben = join(2, "ben");
  const laptop = makeDevice(2);
  await ben.ask({ op: "device.register", bundle: laptop.bundle });
  await ben.ask({ op: "device.register", bundle: ben.device.bundle });
  const all = [ana.device.deviceId, ben.device.deviceId, laptop.deviceId];
  await ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", lobby.id, 1, all) });

  await refused(ben.ask({ op: "device.remove", deviceId: ben.device.deviceId }), "invalid");
  await refused(ben.ask({ op: "device.remove", deviceId: ana.device.deviceId }), "forbidden");
  await refused(ben.ask({ op: "device.remove", deviceId: randomB64(16) }), "not_found");
  await refused(ben.ask({ op: "device.remove" }), "not_found");

  await ben.ask({ op: "device.remove", deviceId: laptop.deviceId });
  assert.deepEqual(store.devicesOf(2), [ben.device.deviceId]);
  assert.deepEqual(store.epochsFor(lobby.id, laptop.deviceId), []);
  assert.deepEqual(ana.events("devices").at(-1)!.devices.map((bundle: Frame) => bundle.deviceId), all.slice(0, 2));
  assert.deepEqual(ana.events("e2ee.rekey").at(-1), { event: "e2ee.rekey", scope: "text", channelId: lobby.id, epoch: 2, devices: all.slice(0, 2) });
  // Gone: no longer a recipient.
  await refused(ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", lobby.id, 2, all) }), "invalid");
  await ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", lobby.id, 2, all.slice(0, 2)) });

  // An admin removes someone else's device, but not one that is connected.
  store.grantRole(1, "admin", "test");
  await refused(ana.ask({ op: "device.remove", deviceId: ben.device.deviceId }), "invalid");
  const old = makeDevice(2);
  await ben.ask({ op: "device.register", bundle: old.bundle });
  await ben.ask({ op: "device.register", bundle: ben.device.bundle });
  await ana.ask({ op: "device.remove", deviceId: old.deviceId });
  assert.deepEqual(store.devicesOf(2), [ben.device.deviceId]);
  assert.equal(store.auditLog()[0].action, "device.remove");
  // A removed device may register again; it is a fresh start.
  await ben.ask({ op: "device.register", bundle: old.bundle });
  assert.equal(store.devicesOf(2).length, 2);
});

test("devices unseen for 90 days are removed, with their wraps; connected ones count as seen", async () => {
  const { store, hub, join } = setup();
  const [lobby] = store.channels();
  mock.timers.enable({ apis: ["Date"], now: Date.now() });
  try {
    const ana = join(1, "ana");
    const ben = join(2, "ben");
    const all = [ana.device.deviceId, ben.device.deviceId];
    await ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", lobby.id, 1, all) });
    hub.detach(ben.connection, 1000);
    mock.timers.tick(89 * 86_400_000);
    hub.expireDevices();
    assert.equal(store.devicesOf(2).length, 1);
    mock.timers.tick(2 * 86_400_000);
    hub.expireDevices();
    assert.deepEqual(store.devicesOf(2), []);
    assert.deepEqual(store.devicesOf(1), [ana.device.deviceId], "connected the whole time");
    assert.deepEqual(store.epochsFor(lobby.id, ben.device.deviceId), []);
    assert.deepEqual(ana.events("devices").at(-1)!.devices.map((bundle: Frame) => bundle.deviceId), [ana.device.deviceId]);
    assert.deepEqual(ana.events("e2ee.rekey").at(-1)!.devices, [ana.device.deviceId]);
    // Reconnecting registers it again and marks it seen.
    join(2, "ben");
    mock.timers.tick(60 * 86_400_000);
    hub.expireDevices();
    assert.equal(store.devicesOf(2).length, 1);
  } finally {
    mock.timers.reset();
  }
});

test("an asked device that stays silent is passed over: after 30 s for text, 10 s for voice, and round again once all were tried", async () => {
  const { store, hub, join } = setup();
  const [lobby] = store.channels();
  mock.timers.enable({ apis: ["setTimeout", "Date"], now: Date.now() });
  try {
    hub.voiceRekeyMs = 300;
    const ana = join(1, "ana");
    store.grantRole(1, "admin", "test");
    mock.timers.tick(1);
    const ben = join(2, "ben");
    mock.timers.tick(1);
    const cy = join(3, "cy");
    mock.timers.tick(1);
    const dan = join(4, "dan");
    const all = [ana, ben, cy, dan].map((person) => person.device.deviceId);
    await ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", lobby.id, 1, all) });
    const asked = (...people: (typeof ana)[]) => people.map((person) => person.events("e2ee.rekey").filter((frame) => frame.scope === "text").length);

    await ana.ask({ op: "member.ban", userId: 4 });
    assert.deepEqual(asked(ana, ben, cy), [1, 0, 0]);
    mock.timers.tick(29_000);
    assert.deepEqual(asked(ana, ben, cy), [1, 0, 0]);
    mock.timers.tick(1_000);
    assert.deepEqual(asked(ana, ben, cy), [1, 1, 0], "ana is silent: ben next");
    // Ana's late commit would still be taken; here nobody answers.
    mock.timers.tick(30_000);
    assert.deepEqual(asked(ana, ben, cy), [1, 1, 1]);
    mock.timers.tick(30_000);
    assert.deepEqual(asked(ana, ben, cy), [2, 1, 1], "everyone tried: start over");
    assert.equal(ana.events("e2ee.rekey").at(-1)!.epoch, 2);
    await cy.ask({ op: "e2ee.commit", commit: makeCommit(cy.device, "text", lobby.id, 2, all.slice(0, 3)) });
    mock.timers.tick(120_000);
    assert.deepEqual(asked(ana, ben, cy), [2, 1, 1], "done: nobody else is asked");

    // Voice: ana is there longest; ben is asked 10 s later if she stays silent, then cy.
    const voiceAsked = (...people: (typeof ana)[]) => people.map((person) => person.events("e2ee.rekey").filter((frame) => frame.scope === "voice").length);
    for (const person of [ana, ben, cy]) {
      await person.ask({ op: "channel.join", channelId: lobby.id });
      mock.timers.tick(1);
    }
    mock.timers.tick(300);
    assert.deepEqual(voiceAsked(ana, ben, cy), [1, 0, 0]);
    mock.timers.tick(10_000);
    assert.deepEqual(voiceAsked(ana, ben, cy), [1, 1, 0]);
    assert.deepEqual(ben.events("e2ee.rekey").at(-1), { event: "e2ee.rekey", scope: "voice", channelId: lobby.id, epoch: 1, devices: all.slice(0, 3) });
    // Only the device asked now may commit.
    await assert.rejects(ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "voice", lobby.id, 1, all.slice(0, 3)) }), (error) => error instanceof Refusal && error.code === "stale");
    mock.timers.tick(10_000);
    mock.timers.tick(10_000);
    assert.deepEqual(voiceAsked(ana, ben, cy), [2, 1, 1]);
    await ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "voice", lobby.id, 1, all.slice(0, 3)) });
    mock.timers.tick(60_000);
    assert.deepEqual(voiceAsked(ana, ben, cy), [2, 1, 1], "committed: nobody else is asked");
  } finally {
    mock.timers.reset();
  }
});

test("only sealed messages are taken; sealed text is stored and comes back in history and replies; old plain rows still read", async () => {
  const { store, join, refused } = setup();
  const lobby = store.channels()[0].id;
  const ana = join(1, "ana");
  const ben = join(2, "ben");
  const old = store.addMessage(lobby, 1, "from before encryption");

  await refused(ana.ask({ op: "text.send", channelId: lobby, body: "hello" }), "invalid");
  await assert.rejects(ana.ask({ op: "text.send", channelId: lobby, body: "hello" }), /only takes encrypted messages/);
  // No text epoch yet, so nothing can be sealed for this channel.
  await refused(ana.ask({ op: "text.send", channelId: lobby, sealed: makeSealed(ana.device, 1) }), "invalid");
  await ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", lobby, 1, [ana.device.deviceId, ben.device.deviceId]) });
  await refused(ana.ask({ op: "text.send", channelId: lobby, body: "hi", sealed: makeSealed(ana.device, 1) }), "invalid");
  await refused(ana.ask({ op: "text.send", channelId: lobby, sealed: makeSealed(ben.device, 1) }), "invalid");
  await refused(ana.ask({ op: "text.send", channelId: lobby, sealed: makeSealed(ana.device, 2) }), "invalid");
  await refused(ana.ask({ op: "text.send", channelId: lobby, sealed: { ...makeSealed(ana.device, 1), iv: randomB64(16) } }), "invalid");
  await refused(ana.ask({ op: "text.send", channelId: lobby, sealed: { ...makeSealed(ana.device, 1), ct: "" } }), "invalid");

  const sealed = makeSealed(ana.device, 1, 9000);
  const { message } = await ana.ask({ op: "text.send", channelId: lobby, body: "", sealed: { ...sealed, extra: 1 } }) as Frame;
  assert.deepEqual([message.body, message.sealed], ["", sealed]);
  assert.deepEqual(ben.events("message").at(-1)!.message.sealed, sealed);
  const history = (await ben.ask({ op: "text.history", channelId: lobby }) as Frame).messages;
  assert.deepEqual(history.map((row: Frame) => [row.body, row.sealed]), [["from before encryption", null], ["", sealed]]);

  // Replies quote the sealed original, or the plain body of an old one.
  const { message: reply } = await ben.say(lobby, { replyTo: message.id });
  assert.deepEqual(reply.replyTo.sealed, sealed);
  const { message: toOld } = await ben.say(lobby, { replyTo: old.id });
  assert.deepEqual([toOld.replyTo.body, toOld.replyTo.sealed], ["from before encryption", null]);

  // Editing seals too, even an old plain message, and the plain text goes.
  await refused(ana.ask({ op: "text.edit", messageId: old.id, body: "plain again" }), "invalid");
  const resealed = makeSealed(ana.device, 1);
  const { message: edited } = await ana.ask({ op: "text.edit", messageId: old.id, sealed: resealed }) as Frame;
  assert.deepEqual([edited.body, edited.sealed], ["", resealed]);
});

test("channel files carry a sealed record instead of a readable name", async () => {
  const dir = mkdtempSync(joinPath(tmpdir(), "invid-voice-meta-"));
  try {
    const { store, hub, join, refused } = setup(dir);
    const lobby = store.channels()[0].id;
    const ana = join(1, "ana");
    const upload = (name: unknown, meta: unknown) => hub.addFile(ana.connection, lobby, name, 5, Readable.from([Buffer.from("bytes")]), meta);
    await ana.say(lobby);
    const meta = makeSealed(ana.device, 1, 300);
    const file = await upload("ignored secret name.txt", meta);
    assert.deepEqual([file.name, file.meta], ["file", meta]);
    const listed = (await ana.ask({ op: "files.list", channelId: lobby }) as Frame).files;
    assert.deepEqual(listed[0].meta, meta);
    assert.ok(!JSON.stringify(store.files(lobby)).includes("secret"));
    await refused(upload(undefined, makeSealed(ana.device, 7)), "invalid");
    await refused(upload(undefined, { ...meta, ct: randomB64(4000) }), "invalid");
    await refused(upload(undefined, undefined), "invalid");
    // Old-style uploads with a name still work.
    assert.equal((await upload("notes.txt", undefined)).meta, null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a session ends on a normal close or takeover, and lives two minutes after a dropped connection", () => {
  const { hub, join } = setup();
  const now = Date.now();
  mock.timers.enable({ apis: ["Date"], now });
  try {
    const ana = join(1, "ana");
    const quiet = { send() {}, close() {} };
    // Dropped: the same token reconnects within two minutes.
    hub.detach(ana.connection, 1006);
    const again = hub.attach(ana.token, quiet)!;
    assert.ok(again);
    assert.equal(hub.sessionConnection(ana.token), again);
    // Closed on purpose: the token is spent.
    hub.detach(again, 1000);
    assert.equal(hub.attach(ana.token, quiet), null);

    // Taken over by a new session from the same device: the old one ends at once.
    const ben = join(2, "ben");
    const { token } = hub.createSession({ id: 2, username: "ben", avatar: null }, undefined);
    const replacement = hub.attach(token, quiet)!;
    assert.deepEqual(ben.closed, [], "another device until it says which it is");
    void hub.handle(replacement, { op: "device.register", bundle: ben.device.bundle });
    assert.deepEqual(ben.closed, [4001]);
    assert.throws(() => hub.sessionConnection(ben.token), (error) => error instanceof Refusal && error.code === "signed_out");
    assert.equal(hub.attach(ben.token, quiet), null);
    hub.detach(ben.connection, 4001);
    assert.deepEqual(hub.online.get(2), [replacement]);

    // An open connection's session does not expire; a dropped one does after two minutes.
    mock.timers.tick(3 * 3600_000);
    assert.equal(hub.sessionConnection(token), replacement);
    hub.detach(replacement, 1006);
    mock.timers.tick(121_000);
    assert.equal(hub.attach(token, quiet), null);
    // An unused session lasts as long.
    const fresh = hub.createSession({ id: 3, username: "cy", avatar: null }, undefined);
    assert.equal(fresh.expiresAt, Date.now() + 120_000);
    mock.timers.tick(121_000);
    assert.equal(hub.attach(fresh.token, quiet), null);
  } finally {
    mock.timers.reset();
  }
});

test("the history device: made and dropped with the setting, a recipient of rekeys, and shares what it holds with newcomers", async () => {
  const { store, hub, join, refused } = setup();
  const [lobby] = store.channels();
  const ana = join(1, "ana");
  store.grantRole(1, "admin", "test");
  const ben = join(2, "ben");
  await ana.say(lobby.id);

  store.setSetting("historyEscrow", "1");
  hub.syncHistory();
  const history = ana.events("history").at(-1)!.history;
  assert.equal(history.userId, 0);
  assert.deepEqual(parseBundle(history, 0), history, "a properly signed bundle");
  assert.deepEqual(join(3, "cy").events("hello")[0].history, history);
  assert.ok(!store.deviceBundles().some((bundle) => bundle.deviceId === history.deviceId), "not anyone's device");
  // It lacks epoch 1, so the online holders are asked to share it.
  assert.deepEqual(ana.events("e2ee.need").at(-1), { event: "e2ee.need", channelId: lobby.id, device: history.deviceId, epochs: [1] });

  // A new epoch wrapped for it too; it is a valid recipient.
  const secret = randomBytes(32);
  await ana.ask({ op: "e2ee.commit", commit: realCommit(ana.device, lobby.id, 2, secret, [ana.device.bundle, ben.device.bundle, history]) });

  // A newcomer asks for keys: the server opens its wrap and shares epoch 2, signed by the history device.
  const dan = join(4, "dan");
  const keys = await dan.ask({ op: "e2ee.keys", channelId: lobby.id }) as Frame;
  const share = dan.events("e2ee.commit").at(-1)!.commit;
  assert.deepEqual([share.epoch, share.sender, share.wraps[0].device], [2, history.deviceId, dan.device.deviceId]);
  assert.ok(signedBy(share, history.ed25519));
  assert.ok(unwrapSecret(dan.device.keys, share.wraps[0], { scope: "text", channelId: lobby.id, epoch: 2, sender: history.deviceId }).equals(secret));
  assert.deepEqual(keys.epochs.map((commit: Frame) => commit.epoch), [2]);
  // Epoch 1 it does not hold: members are asked for dan.
  assert.deepEqual(ben.events("e2ee.need").at(-1)!.device, dan.device.deviceId);
  assert.deepEqual(ben.events("e2ee.need").at(-1)!.epochs, [1]);

  // Rekeys after a ban include it.
  await ana.ask({ op: "member.ban", userId: 2 });
  assert.ok(ana.events("e2ee.rekey").at(-1)!.devices.includes(history.deviceId));

  // Off: its keys and wraps go; the share dan received stays.
  store.setSetting("historyEscrow", "0");
  hub.syncHistory();
  assert.equal(ana.events("history").at(-1)!.history, null);
  assert.equal(store.peekSecret("historyDevice"), undefined);
  assert.deepEqual(store.epochsFor(lobby.id, history.deviceId), []);
  assert.deepEqual(store.epochsFor(lobby.id, dan.device.deviceId).map((commit) => commit.sender), [history.deviceId]);
  await refused(ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", lobby.id, 3, [history.deviceId]) }), "invalid");
});

test("the database overwrites deleted data, and the first-start key is forgotten once any key is redeemed", () => {
  const store = new Store(":memory:");
  assert.equal(store.pragma("secure_delete"), 1);
  const first = store.createPrivilegeKey("First start");
  store.secret("initialPrivilegeKey", () => first.key);
  const other = store.createPrivilegeKey("for Sam");
  store.touchMember(1, "sam", null);
  assert.equal(store.redeemPrivilegeKey(other.key, store.member(1)!), true);
  assert.equal(store.peekSecret("initialPrivilegeKey"), undefined);
  store.close();
});
