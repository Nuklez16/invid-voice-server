import assert from "node:assert/strict";
import test from "node:test";
import { guessAddress, inviteLink, isLocal, linkAddress } from "../panel/src/link.ts";

const TOKEN = "AbCdEfGhIjKlMnOpQrSt-_";
const FP = "AB".repeat(32).match(/../g)!.join(":");

test("the panel's invite link is the one the app makes", () => {
  // The desktop app's own tests read and make these same strings.
  const tail = `&fp=${"ab".repeat(32)}&t=${TOKEN}`;
  for (const [address, shown] of [
    ["voice.example.org", "voice.example.org"],
    [" Voice.Example.org:9987 ", "voice.example.org"],
    ["203.0.113.7:9000", "203.0.113.7:9000"],
    ["[2001:db8::7]:9000", "%5B2001:db8::7%5D:9000"],
    ["[::1]", "%5B::1%5D"],
  ]) assert.equal(inviteLink(address, FP, TOKEN), `invid://join?a=${shown}${tail}`);
  for (const bad of ["", "a b", "https://voice.example.org", "voice.example.org/x", "voice:0", "voice:70000", "a&t=x", "2001:db8::7"]) {
    assert.equal(inviteLink(bad, FP, TOKEN), null, bad);
  }
  assert.equal(inviteLink("voice.example.org", "", TOKEN), null);
  // The server names the address of a short link this way.
  assert.equal(linkAddress(" Voice.Example.org "), "voice.example.org:9987");
  assert.equal(linkAddress("[2001:DB8::7]:9000"), "[2001:db8::7]:9000");
  assert.equal(linkAddress("a_b"), null);
});

test("links use what is configured before what the panel was opened at", () => {
  const connect = { port: 9987, address: null, addresses: ["192.168.1.5"] };
  assert.equal(guessAddress({ ...connect, address: { host: "voice.example.org", port: 9987 } }, "10.0.0.2"), "voice.example.org");
  assert.equal(guessAddress({ ...connect, address: { host: "203.0.113.7", port: 9000 } }, "10.0.0.2"), "203.0.113.7:9000");
  // The router's port, not the one the server listens on.
  assert.equal(guessAddress({ ...connect, port: 9000, address: { host: "203.0.113.7", port: 9987 } }, ""), "203.0.113.7");
  assert.equal(guessAddress({ ...connect, port: 9000 }, ""), "192.168.1.5:9000");
  assert.equal(guessAddress(connect, "panel.example.org"), "panel.example.org");
  // Through a tunnel or on the server itself, the panel's address says nothing.
  for (const here of ["127.0.0.1", "localhost", "[::1]"]) assert.equal(guessAddress(connect, here), "192.168.1.5");
  assert.equal(guessAddress({ ...connect, address: { host: "2001:db8::7", port: 9987 } }, ""), "[2001:db8::7]");
  assert.equal(guessAddress({ ...connect, port: 9000, addresses: [] }, "localhost"), "");
});

test("an address only this network can use is told apart", () => {
  for (const host of ["localhost", "192.168.1.5", "10.1.2.3", "172.20.0.1", "127.0.0.1", "[::1]", "[fd00::1]", "den.local"]) assert(isLocal(host), host);
  for (const host of ["voice.example.org", "203.0.113.7", "172.32.0.1", "[2001:db8::7]"]) assert(!isLocal(host), host);
});
