// The server's history device against the app's own E2EE code
// (Invid Desktop, src/services/voice/e2ee): bundles, wraps both ways, and
// commits each side signs must check out on the other. Skipped when the app's
// repository is not beside this one.

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { test } from "node:test";
import { commitSignedBytes, parseBundle, parseCommit, verifySignature } from "../src/e2ee.ts";
import { createHistoryDevice, historyShare, unwrapSecret, wrapSecret } from "../src/history.ts";

const APP = process.env.INVID_DESKTOP_E2EE ?? "/srv/invid-desktop-app/src/services/voice/e2ee";
const skip = existsSync(`${APP}/commit.ts`) && existsSync(`${APP}/../../../../node_modules/@noble/post-quantum`)
  ? false
  : `the app's E2EE module is not at ${APP}`;

type Any = Record<string, any>;

async function app(): Promise<{ device: Any; wrap: Any; commit: Any }> {
  const [device, wrap, commit] = await Promise.all(["device", "wrap", "commit"].map((name) => import(`${APP}/${name}.ts`)));
  return { device, wrap, commit };
}

test("the app and the server's history device read each other's bundles, wraps and commits", { skip }, async () => {
  const { device, wrap, commit } = await app();
  const channelId = "ch_interop";
  const mine = device.createDevice(7);
  const history = createHistoryDevice();

  // Bundles: each side checks the other's self-signature.
  assert.deepEqual(parseBundle(mine.bundle, 7), mine.bundle);
  assert.equal(device.verifyBundle(history.bundle), true);

  // The app wraps an epoch secret for the history device; the server opens it.
  const secret = randomBytes(32);
  const toHistory = await wrap.wrapSecret(new Uint8Array(secret), history.bundle, { scope: "text", channelId, epoch: 3, senderDeviceId: mine.bundle.deviceId });
  assert.ok(unwrapSecret(history, toHistory, { scope: "text", channelId, epoch: 3, sender: mine.bundle.deviceId }).equals(secret));
  assert.throws(() => unwrapSecret(history, toHistory, { scope: "text", channelId, epoch: 4, sender: mine.bundle.deviceId }), "bound to its epoch");

  // The server wraps for the app's device; the app opens it.
  const toApp = wrapSecret(secret, mine.bundle, { scope: "text", channelId, epoch: 3, sender: history.bundle.deviceId });
  const opened = await wrap.unwrapSecret(toApp, mine, { scope: "text", channelId, epoch: 3, senderDeviceId: history.bundle.deviceId });
  assert.ok(Buffer.from(opened).equals(secret));

  // A share signed by the history device passes the app's verifyCommit and opens.
  const { header, wraps } = historyShare(history, channelId, 3, secret, mine.bundle);
  const share = { ...header, wraps };
  assert.equal(await commit.verifyCommit(share, history.bundle), true);
  assert.ok(Buffer.from(await commit.openCommit(share, mine)).equals(secret));
  assert.equal(await commit.verifyCommit({ ...share, createdAt: share.createdAt + 1 }, history.bundle), false);

  // A commit the app makes passes the server's checks, pairs and signature alike.
  const other = device.createDevice(8);
  const made = await commit.createCommit({ scope: "text", channelId, epoch: 4, secret: new Uint8Array(secret), sender: mine, recipients: [other.bundle, history.bundle, mine.bundle] });
  const sent = { ...made, pairs: made.pairs ?? await commit.commitPairs(made.wraps) };
  const parsed = parseCommit(sent);
  assert.deepEqual(parsed.header.pairs, sent.pairs);
  const { sig, ...signed } = parsed.header;
  assert.equal(verifySignature(mine.bundle.ed25519, commitSignedBytes(signed), sig), true);
  const held = made.wraps.find((item: Any) => item.device === history.bundle.deviceId);
  assert.ok(unwrapSecret(history, held, { scope: "text", channelId, epoch: 4, sender: mine.bundle.deviceId }).equals(secret));
});
