import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join as joinPath } from "node:path";
import { Readable } from "node:stream";
import { after as cleanUp, test } from "node:test";
import { hashPassword } from "../src/auth.ts";
import { Hub, PANEL, Refusal, type Connection, type Socket } from "../src/hub.ts";
import type { Voice, VoiceState } from "../src/livekit.ts";
import { silenceLogs } from "../src/log.ts";
import { Store } from "../src/store.ts";

silenceLogs(true);

type Frame = Record<string, any>;

/** The voice service, recording what the hub asks of it. */
function fakeVoice() {
  const calls: string[] = [];
  const voice = {
    state: "running" as VoiceState,
    joinToken: async (channel: { id: string }, member: { id: number }) => {
      calls.push(`token ${channel.id} ${member.id}`);
      return `token-${channel.id}-${member.id}`;
    },
    remove: async (room: string, identity: number | string) => void calls.push(`remove ${room} ${identity}`),
    setCanPublish: async (channel: { id: string }, identity: number, allowed: boolean) => void calls.push(`publish ${channel.id} ${identity} ${allowed}`),
    closeRoom: async (room: string) => void calls.push(`close ${room}`),
  };
  return { voice: voice as unknown as Voice, calls, set: (state: VoiceState) => { voice.state = state; } };
}

function setup(filesDir?: string) {
  const store = new Store(":memory:");
  const { voice, calls, set } = fakeVoice();
  const hub = new Hub(store, voice, "test", filesDir);
  const join = (id: number, username: string) => {
    const frames: Frame[] = [];
    const closed: number[] = [];
    const socket: Socket = { send: (data) => frames.push(JSON.parse(data)), close: (code) => closed.push(code ?? 1000) };
    const { token } = hub.createSession({ id, username, avatar: null }, undefined);
    const connection = hub.attach(token, socket) as Connection;
    assert.ok(connection, `${username} attached`);
    const events = (name: string) => frames.filter((frame) => frame.event === name);
    return { connection, frames, closed, events, token, ask: (request: Frame) => hub.handle(connection, request) };
  }
  const refused = (work: Promise<unknown>, code: string) =>
    assert.rejects(work, (error) => error instanceof Refusal && error.code === code, `expected ${code}`);
  return { store, hub, calls, setVoice: set, join, refused };
}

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

  const { message } = await ana.ask({ op: "text.send", channelId: lobby.id, body: "  hello there  " }) as Frame;
  assert.equal(message.body, "hello there");
  assert.equal(ben.events("message")[0].message.author.username, "ana");

  await refused(ana.ask({ op: "text.send", channelId: lobby.id, body: "   " }), "invalid");
  await refused(ana.ask({ op: "text.send", channelId: lobby.id, body: "x".repeat(2001) }), "invalid");
  await refused(ben.ask({ op: "text.edit", messageId: message.id, body: "mine now" }), "forbidden");
  await refused(ben.ask({ op: "text.delete", messageId: message.id }), "forbidden");

  await ana.ask({ op: "text.edit", messageId: message.id, body: "hello again" });
  assert.equal(ben.events("message.updated")[0].message.body, "hello again");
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

  // Flooding is refused.
  for (let index = 0; index < 7; index += 1) await ana.ask({ op: "text.send", channelId: lobby.id, body: `spam ${index}` });
  await refused(ana.ask({ op: "text.send", channelId: lobby.id, body: "one more" }), "slow_down");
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
  const { message } = await ben.ask({ op: "text.send", channelId: lobby.id, body: "rude" }) as Frame;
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
  // Reconnecting does not count against the limit, and replaces the old connection.
  const again = join(1, "ana");
  assert.deepEqual(ana.closed, [4001]);
  assert.equal(hub.online.get(1), again.connection);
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

  // Typing reaches everyone else, not the typist, and at most every two seconds.
  await ben.ask({ op: "typing", channelId: lobby });
  await ben.ask({ op: "typing", channelId: lobby });
  assert.deepEqual(ana.events("typing").map((frame) => [frame.channelId, frame.userId]), [[lobby, 2]]);
  assert.equal(ben.events("typing").length, 0);
  // Sending a message ends it, so the next keystroke is passed on at once.
  await ben.ask({ op: "text.send", channelId: lobby, body: "back" });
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

test("chat attachments are checked by their bytes, sent with a message, and cleared with it", async () => {
  const dir = mkdtempSync(joinPath(tmpdir(), "invid-voice-attach-"));
  try {
    const { store, hub, join, refused } = setup(dir);
    const ana = join(1, "ana");
    const ben = join(2, "ben");
    const lobby = ana.events("hello")[0].channels[0].id;
    assert.deepEqual(ana.events("hello")[0].limits.attachments, { image: 10 * 1048576, video: 50 * 1048576, audio: 20 * 1048576 });
    const upload = (who: typeof ana, name: string, type: string, bytes: Buffer, channelId: string = lobby) =>
      hub.addAttachment(who.connection, channelId, name, type, bytes.length, Readable.from([bytes]));

    const image = await upload(ana, "clutch.png", "image/png", Buffer.concat([PNG, Buffer.alloc(100)]));
    assert.equal(image.kind, "image");
    assert.equal(image.type, "image/png");
    // A file that claims to be an image but is not is refused and not kept.
    await refused(upload(ana, "evil.png", "image/png", Buffer.from("<script>alert(1)</script>")), "invalid");
    await refused(upload(ana, "page.html", "text/html", Buffer.from("<html>")), "invalid");
    const sound = await upload(ana, "call.ogg", "audio/ogg", Buffer.from("OggS\0\x02rest of the file"));
    assert.equal(sound.type, "audio/ogg");
    const video = await upload(ana, "round.webm", "video/webm", Buffer.from("1a45dfa3000000000000000000000000", "hex"));
    assert.equal(video.type, "video/webm");
    assert.equal(readdirSync(dir).length, 3);

    // Someone else's attachment cannot be sent, nor one meant for another channel.
    await refused(ben.ask({ op: "text.send", channelId: lobby, body: "mine now", attachmentIds: [image.id] }), "invalid");
    // In the order sent, not the order uploaded.
    const { message } = await ana.ask({ op: "text.send", channelId: lobby, body: "", attachmentIds: [sound.id, image.id] }) as Frame;
    assert.equal(message.body, "");
    assert.deepEqual(message.attachments.map((item: Frame) => item.name), ["call.ogg", "clutch.png"]);
    assert.deepEqual(ben.events("message").at(-1)!.message.attachments.map((item: Frame) => item.kind), ["audio", "image"]);
    assert.deepEqual((await ben.ask({ op: "text.history", channelId: lobby }) as Frame).messages.at(-1).attachments.length, 2);
    // Sent once only.
    await refused(ana.ask({ op: "text.send", channelId: lobby, body: "again", attachmentIds: [image.id] }), "invalid");
    await refused(ana.ask({ op: "text.send", channelId: lobby, body: "" }), "invalid");
    assert.equal(hub.openAttachment(image.id).attachment.type, "image/png");

    // Limits come from the panel's settings; 0 refuses that kind.
    store.setSetting("maxVideoMb", "0");
    await refused(upload(ana, "b.webm", "video/webm", Buffer.from("1a45dfa3", "hex")), "files_off");
    store.setSetting("maxImageMb", "1");
    await refused(hub.addAttachment(ana.connection, lobby, "big.png", "image/png", 2 * 1048576, Readable.from([PNG])), "too_large");

    // Deleting the message deletes what it carried.
    await ana.ask({ op: "text.delete", messageId: message.id });
    assert.deepEqual(readdirSync(dir), [video.id], "only the unsent video is left");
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

  const { message: question } = await ana.ask({ op: "text.send", channelId: lobby, body: "scrim at 8?" }) as Frame;
  assert.equal(question.replyTo, null);
  assert.deepEqual(question.reactions, []);
  const { message: answer } = await ben.ask({ op: "text.send", channelId: lobby, body: "in", replyTo: question.id }) as Frame;
  assert.deepEqual(answer.replyTo, { id: question.id, author: { id: 1, username: "ana" }, body: "scrim at 8?", deleted: false, attachments: 0 });
  await refused(ben.ask({ op: "text.send", channelId: lobby, body: "x", replyTo: 9999 }), "not_found");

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
  await ana.ask({ op: "text.edit", messageId: question.id, body: "scrim at 9?" });
  assert.equal((await ben.ask({ op: "text.history", channelId: lobby }) as Frame).messages.at(-1).replyTo.body, "scrim at 9?");
  await ana.ask({ op: "text.delete", messageId: question.id });
  const after = (await ben.ask({ op: "text.history", channelId: lobby }) as Frame).messages;
  assert.deepEqual(after.at(-1).replyTo, { id: question.id, author: { id: 1, username: "ana" }, body: "", deleted: true, attachments: 0 });
  assert.deepEqual(after.at(-2).reactions, []);
  await refused(ben.ask({ op: "reaction.add", messageId: question.id, emoji: "👍" }), "not_found");
});

test("a message gathers at most 20 different reactions", async () => {
  const { join, refused } = setup();
  const ana = join(1, "ana");
  const lobby = ana.events("hello")[0].channels[0].id;
  const { message } = await ana.ask({ op: "text.send", channelId: lobby, body: "react" }) as Frame;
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
    const image = await hub.addAttachment(ana.connection, channel.id, "map.png", "image/png", PNG.length + 10, Readable.from([Buffer.concat([PNG, Buffer.alloc(10)])]));
    const { message } = await ana.ask({ op: "text.send", channelId: channel.id, body: "hello", attachmentIds: [image.id] }) as Frame;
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
