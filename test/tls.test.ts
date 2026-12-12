// The app's port only speaks TLS 1.3 with the hybrid post-quantum group
// X25519MLKEM768 (src/tlsPolicy.ts): older or classical-only clients are
// refused, never downgraded. Boots the whole server like server.test.ts, so
// it is skipped when the LiveKit binary has not been fetched.

import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { createServer } from "node:net";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { connect, type ConnectionOptions } from "node:tls";
import { App } from "../src/app.ts";
import { findBinary } from "../src/livekit.ts";
import { silenceLogs } from "../src/log.ts";
import { Store } from "../src/store.ts";
import { startPanelServer } from "../src/panelServer.ts";
import { fingerprintOf, makeSelfSigned } from "../src/tls.ts";
import { makeIssuer, tempDir } from "./helpers.ts";

silenceLogs(true);

const skip = existsSync(findBinary()) ? false : "livekit-server is not in bin/ (npm run fetch:livekit)";

async function freePorts(count: number): Promise<number[]> {
  const servers = await Promise.all(Array.from({ length: count }, () => new Promise<ReturnType<typeof createServer>>((resolve) => {
    const server = createServer();
    server.listen(0, "127.0.0.1", () => resolve(server));
  })));
  const ports = servers.map((server) => (server.address() as { port: number }).port);
  await Promise.all(servers.map((server) => new Promise((resolve) => server.close(resolve))));
  return ports;
}

let app: App;
let clientPort: number;

before(async () => {
  if (skip) return;
  const dataDir = tempDir("tls");
  const [port, panelPort, livekitPort, rtcTcp, rtcUdp] = await freePorts(5);
  clientPort = port;
  const store = new Store(join(dataDir, "voice.db"));
  store.setSetting("clientPort", String(clientPort));
  store.setSetting("panelPort", String(panelPort));
  store.setSetting("rtcTcpPort", String(rtcTcp));
  store.setSetting("rtcUdpPort", String(rtcUdp));
  store.setSetting("publicIp", "127.0.0.1");
  store.close();
  app = new App({ dataDir, keysSource: makeIssuer().keysFile, livekitPort });
  await app.start();
});

after(async () => {
  await app?.stop();
});

type Outcome =
  | { ok: true; protocol: string | null; cipher: string; group: string | undefined }
  | { ok: false; code: string };

/** One handshake with the app's port; the self-signed certificate is accepted. */
function handshake(options: ConnectionOptions, port = clientPort): Promise<Outcome & { fingerprint?: string }> {
  return new Promise((resolve) => {
    const socket = connect({ host: "127.0.0.1", port, rejectUnauthorized: false, ...options }, () => {
      const outcome: Outcome = {
        ok: true,
        protocol: socket.getProtocol(),
        cipher: socket.getCipher().standardName,
        group: (socket.getEphemeralKeyInfo() as { name?: string } | null)?.name,
      };
      if (options.servername === "fingerprint") return void (socket.end(), resolve({ ...outcome, fingerprint: socket.getPeerCertificate().fingerprint256 }));
      socket.end();
      resolve(outcome);
    });
    socket.on("error", (error: NodeJS.ErrnoException) => resolve({ ok: false, code: error.code ?? error.message }));
  });
}

test("a TLS 1.2 client is refused", { skip }, async () => {
  const outcome = await handshake({ minVersion: "TLSv1.2", maxVersion: "TLSv1.2" });
  assert.equal(outcome.ok, false);
  assert.match((outcome as { code: string }).code, /PROTOCOL_VERSION/);
});

test("a TLS 1.3 client offering only classical X25519 is refused", { skip }, async () => {
  const outcome = await handshake({ minVersion: "TLSv1.3", ecdhCurve: "X25519" });
  assert.equal(outcome.ok, false);
  assert.match((outcome as { code: string }).code, /HANDSHAKE_FAILURE/);
});

test("a TLS 1.3 client offering only AES-128-GCM is refused", { skip }, async () => {
  const outcome = await handshake({ minVersion: "TLSv1.3", ciphers: "TLS_AES_128_GCM_SHA256", ecdhCurve: "X25519MLKEM768" });
  assert.equal(outcome.ok, false);
});

test("a client offering X25519MLKEM768 gets TLS 1.3, AES-256-GCM and the hybrid group", { skip }, async () => {
  const outcome = await handshake({ minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768:X25519" });
  assert.deepEqual(outcome, { ok: true, protocol: "TLSv1.3", cipher: "TLS_AES_256_GCM_SHA384", group: "X25519MLKEM768" });
});

test("the server's suite order wins over a client that prefers ChaCha20", { skip }, async () => {
  const outcome = await handshake({
    minVersion: "TLSv1.3",
    ciphers: "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384",
    ecdhCurve: "X25519MLKEM768",
  });
  assert.deepEqual(outcome, { ok: true, protocol: "TLSv1.3", cipher: "TLS_AES_256_GCM_SHA384", group: "X25519MLKEM768" });
});

test("ChaCha20-Poly1305 is accepted when it is all the client has", { skip }, async () => {
  const outcome = await handshake({ minVersion: "TLSv1.3", ciphers: "TLS_CHACHA20_POLY1305_SHA256", ecdhCurve: "X25519MLKEM768" });
  assert.deepEqual(outcome, { ok: true, protocol: "TLSv1.3", cipher: "TLS_CHACHA20_POLY1305_SHA256", group: "X25519MLKEM768" });
});

async function certificate() {
  const made = await makeSelfSigned(["127.0.0.1"]);
  return { ...made, fingerprint: fingerprintOf(made.cert), mode: "self-signed", expiresAt: Date.now() + 86400_000, problem: "" };
}

test("an exposed panel serves a renewed certificate, with the same TLS policy", async () => {
  const [panelPort] = await freePorts(1);
  const store = new Store(":memory:");
  store.setSetting("panelHost", "0.0.0.0");
  store.setSetting("panelPort", String(panelPort));
  const first = await certificate();
  const panel = await startPanelServer({
    store, hub: {} as never, voice: {} as never, version: "test", assets: tempDir("assets"), certificate: () => first, restart() {},
  });
  try {
    const hybrid = { minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768", servername: "fingerprint" } as const;
    assert.equal((await handshake(hybrid, panelPort)).fingerprint, first.fingerprint);
    const renewed = await certificate();
    panel.setCertificate(renewed);
    const after = await handshake(hybrid, panelPort);
    assert.deepEqual([after.fingerprint, after.ok && after.group], [renewed.fingerprint, "X25519MLKEM768"]);
    // The policy still holds on the renewed context.
    assert.equal((await handshake({ minVersion: "TLSv1.3", ecdhCurve: "X25519" }, panelPort)).ok, false);
  } finally {
    await panel.close();
    store.close();
  }
});

test("a failed renewal keeps a certificate that is still valid and records the problem for the Overview", { skip }, async () => {
  const hybrid = { minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768", servername: "fingerprint" } as const;
  const current = app.certificate;
  // Pretend the operator's own files are in use and have gone missing.
  app.certificate = { ...current, mode: "files" };
  app.store.setSetting("tlsMode", "files");
  app.store.setSetting("certFile", "/nonexistent/cert.pem");
  app.store.setSetting("keyFile", "/nonexistent/key.pem");
  await app.renewCertificate();
  assert.equal(app.certificate.mode, "files");
  assert.match(app.certificate.problem, /Renewing the certificate failed/);
  assert.equal((await handshake(hybrid)).fingerprint, current.fingerprint);
  // Fixed: the next renewal applies the new one and the warning clears.
  app.store.setSetting("tlsMode", "self-signed");
  await app.renewCertificate();
  assert.deepEqual([app.certificate.mode, app.certificate.problem], ["self-signed", ""]);
});
