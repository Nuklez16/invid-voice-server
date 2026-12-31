// Let's Encrypt certificates, against a small certificate authority run here:
// the first order, a restart that needs none, renewal without a restart, a
// failed renewal that keeps the current certificate, and the self-signed
// fallback when no certificate can be had at all.
//   node acme.mjs <invid-voice>
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash, randomBytes, webcrypto, X509Certificate } from "node:crypto";
import { createServer } from "node:http";
import { createServer as tcpServer } from "node:net";
import { connect } from "node:tls";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { mkdtempSync, readFileSync, rmSync, statSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import * as x509 from "@peculiar/x509";
import { flattenedVerify, importJWK, calculateJwkThumbprint } from "jose";

const [, , program] = process.argv;
const dir = mkdtempSync(join(tmpdir(), "invid-acme-"));
const data = join(dir, "data");
const DAY = 24 * 3600_000;
const algorithm = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" };
let child;

async function freePort() {
  const probe = tcpServer().listen(0, "127.0.0.1");
  await once(probe, "listening");
  const { port } = probe.address();
  probe.close();
  return port;
}
const checkPort = await freePort();
const clientPort = await freePort();
const hookPort = await freePort();

// The authority: one root, and the least of RFC 8555 an order needs.
const rootKeys = await webcrypto.subtle.generateKey(algorithm, true, ["sign", "verify"]);
const root = await x509.X509CertificateGenerator.createSelfSigned({
  serialNumber: "01", name: "CN=Test Authority", notBefore: new Date(Date.now() - DAY), notAfter: new Date(Date.now() + 3650 * DAY),
  signingAlgorithm: algorithm, keys: rootKeys, extensions: [new x509.BasicConstraintsExtension(true, undefined, true)],
}, webcrypto);
const authority = {
  /** What the next orders do: a lifetime in ms, or "refuse" to fail the domain check. */
  plan: [], orders: [], contacts: [], accounts: new Map(), nonces: new Set(), base: "",
};
const server = createServer(async (request, response) => {
  const reply = (status, body, headers = {}) => {
    const nonce = randomBytes(12).toString("base64url");
    authority.nonces.add(nonce);
    const text = typeof body === "string" ? body : JSON.stringify(body ?? {});
    response.writeHead(status, { "Replay-Nonce": nonce, "Content-Type": typeof body === "string" ? "application/pem-certificate-chain" : "application/json", "Content-Length": Buffer.byteLength(text), ...headers });
    response.end(request.method === "HEAD" ? undefined : text);
  };
  try {
    const url = authority.base + request.url;
    if (request.url === "/directory") return reply(200, { newNonce: `${authority.base}/nonce`, newAccount: `${authority.base}/account`, newOrder: `${authority.base}/order` });
    if (request.url === "/nonce") return reply(request.method === "HEAD" ? 200 : 204, {});
    assert.equal(request.method, "POST");
    let text = "";
    for await (const chunk of request) text += chunk;
    const jws = JSON.parse(text);
    const header = JSON.parse(Buffer.from(jws.protected, "base64url"));
    // Every request is signed by the account, for this address, with a nonce used once.
    assert.equal(header.url, url);
    assert(authority.nonces.delete(header.nonce), "a nonce was reused or made up");
    const jwk = header.jwk ?? authority.accounts.get(header.kid);
    assert(jwk, "unknown account");
    await flattenedVerify(jws, await importJWK(jwk, "ES256"));
    const payload = jws.payload ? JSON.parse(Buffer.from(jws.payload, "base64url")) : null;
    const [, kind, id] = request.url.split("/");
    const order = authority.orders[Number(id) - 1];
    const orderView = () => ({ status: order.status, identifiers: order.identifiers, authorizations: [`${authority.base}/authz/${id}`],
      finalize: `${authority.base}/finalize/${id}`, ...(order.certificate ? { certificate: `${authority.base}/cert/${id}` } : {}),
      ...(order.status === "invalid" ? { error: { type: "urn:ietf:params:acme:error:unauthorized", detail: "The check on port 80 did not answer as expected." } } : {}) });
    const challenge = () => ({ type: "http-01", url: `${authority.base}/chall/${id}`, token: order.token, status: order.status === "pending" ? "pending" : order.status === "invalid" ? "invalid" : "valid" });
    switch (kind) {
      case "account": {
        assert(header.jwk && payload.termsOfServiceAgreed);
        const kid = `${authority.base}/acct/${await calculateJwkThumbprint(header.jwk)}`;
        const known = authority.accounts.has(kid);
        authority.accounts.set(kid, header.jwk);
        return reply(known ? 200 : 201, { status: "valid" }, { Location: kid });
      }
      case "acct":
        if (payload?.contact) authority.contacts.push(...payload.contact);
        return reply(200, { status: "valid" });
      case "order": {
        if (id) return reply(200, orderView());
        const step = authority.plan.shift() ?? 90 * DAY;
        authority.orders.push({ status: "pending", identifiers: payload.identifiers, token: randomBytes(16).toString("base64url"), step, jwk });
        const made = authority.orders.length;
        return reply(201, { status: "pending", identifiers: payload.identifiers, authorizations: [`${authority.base}/authz/${made}`], finalize: `${authority.base}/finalize/${made}` },
          { Location: `${authority.base}/order/${made}` });
      }
      case "authz":
        return reply(200, { status: order.status === "pending" ? "pending" : order.status === "invalid" ? "invalid" : "valid", identifier: order.identifiers[0], challenges: [challenge()] });
      case "chall": {
        // The check itself: the token's file must hold the token and the account's thumbprint.
        const answer = await fetch(`http://127.0.0.1:${checkPort}/.well-known/acme-challenge/${order.token}`).then(r => r.text(), () => "");
        const expected = `${order.token}.${await calculateJwkThumbprint(order.jwk)}`;
        order.status = answer === expected && order.step !== "refuse" ? "ready" : "invalid";
        order.answered = answer === expected;
        return reply(200, challenge());
      }
      case "finalize": {
        assert.equal(order.status, "ready");
        const csr = new x509.Pkcs10CertificateRequest(Buffer.from(payload.csr, "base64url"));
        assert(await csr.verify());
        const leaf = await x509.X509CertificateGenerator.create({
          serialNumber: randomBytes(8).toString("hex").replace(/^[89a-f]/, "7"), subject: `CN=${order.identifiers[0].value}`, issuer: root.subject,
          notBefore: new Date(Date.now() - 60_000), notAfter: new Date(Date.now() + order.step), signingAlgorithm: algorithm,
          publicKey: csr.publicKey, signingKey: rootKeys.privateKey,
          extensions: [new x509.SubjectAlternativeNameExtension(order.identifiers.map(i => ({ type: "dns", value: i.value })))],
        }, webcrypto);
        order.certificate = leaf.toString("pem") + "\n" + root.toString("pem") + "\n";
        order.status = "valid";
        return reply(200, orderView());
      }
      case "cert":
        return reply(200, order.certificate);
    }
    reply(404, { type: "urn:ietf:params:acme:error:malformed", detail: "no such resource" });
  } catch (error) {
    reply(400, { type: "urn:ietf:params:acme:error:malformed", detail: String(error.message) });
  }
}).listen(0, "127.0.0.1");
await once(server, "listening");
authority.base = `http://127.0.0.1:${server.address().port}`;

const cli = (...args) => {
  const done = spawnSync(program, ["--data", data, ...args], { encoding: "utf8" });
  assert.equal(done.status, 0, done.stderr);
  return done.stdout.trim();
};
/** Starts the service; the log grows as it runs. */
async function start() {
  child = spawn(program, ["--data", data, "--keys", "/nonexistent"], { stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, INVID_VOICE_ACME_DIRECTORY: `${authority.base}/directory`, INVID_VOICE_ACME_PORT: String(checkPort) } });
  const log = [];
  for (const stream of [child.stdout, child.stderr]) createInterface({ input: stream }).on("line", line => log.push(line));
  await logged(log, "Apps connect on port");
  await sleep(200);
  return log;
}
async function logged(log, text, wait = 30000) {
  const end = Date.now() + wait;
  while (!log.some(line => line.includes(text))) {
    assert(Date.now() < end, `never logged "${text}":\n${log.join("\n")}`);
    await sleep(50);
  }
  return log.find(line => line.includes(text));
}
async function stop() {
  child.kill("SIGTERM");
  if (child.exitCode === null) await once(child, "exit");
}
/** The certificate the service presents to a new connection. */
const presented = (ca = root.toString("pem"), port = clientPort, ecdhCurve = "X25519MLKEM768") => new Promise((resolve, reject) => {
  const socket = connect({ host: "127.0.0.1", port, servername: "voice.test", ca, minVersion: "TLSv1.3", ecdhCurve,
    rejectUnauthorized: Boolean(ca) }, () => {
    const certificate = socket.getPeerX509Certificate();
    socket.destroy();
    resolve(certificate);
  }).on("error", reject);
});
/** The one it presents on the port webhooks are posted to, to an ordinary client. */
const outside = () => presented(root.toString("pem"), hookPort, "X25519");
const stored = () => new X509Certificate(readFileSync(join(data, "tls/voice.test.crt")));
const forget = () => { for (const name of ["voice.test.crt", "voice.test.key"]) rmSync(join(data, "tls", name)); };

try {
  cli("set", "clientPort", String(clientPort));
  cli("set", "integrationsPort", String(hookPort));
  cli("set", "domain", "voice.test");
  cli("set", "acmeEmail", "ops@voice.test");
  cli("set", "tlsMode", "acme");

  // First start: an account, an order, the check answered, and the certificate served.
  let log = await start();
  await logged(log, "Requesting a certificate for voice.test from Let's Encrypt");
  assert(log.some(line => line.includes(`Apps connect on port ${clientPort} (TLS, acme)`)), log.join("\n"));
  assert(!log.some(line => line.includes("Certificate fingerprint")));
  assert.equal(authority.orders.length, 1);
  assert.deepEqual(authority.orders[0].identifiers, [{ type: "dns", value: "voice.test" }]);
  assert.deepEqual(authority.contacts, ["mailto:ops@voice.test"]);
  let serving = await presented();
  assert.equal(serving.subjectAltName, "DNS:voice.test");
  assert.equal(serving.fingerprint256, stored().fingerprint256);
  assert.equal((await outside()).fingerprint256, serving.fingerprint256);
  assert.equal(statSync(join(data, "tls/voice.test.key")).mode & 0o777, 0o600);
  assert.equal(statSync(join(data, "tls/acme-account-p256.key")).mode & 0o777, 0o600);
  // The check is answered only while an order is open.
  await assert.rejects(fetch(`http://127.0.0.1:${checkPort}/`));
  await stop();

  // A certificate with months left is served again without asking for another.
  log = await start();
  assert.equal(authority.orders.length, 1);
  assert.equal((await presented()).fingerprint256, serving.fingerprint256);
  await stop();

  // Thirty days before it ends it is renewed, and new connections get the new one.
  forget();
  authority.plan = [30 * DAY + 4000, 90 * DAY];
  log = await start();
  const short = await presented();
  assert.equal((await outside()).fingerprint256, short.fingerprint256);
  await logged(log, "Now serving the certificate that ends");
  assert.equal(authority.orders.length, 3);
  assert.equal(authority.accounts.size, 1);
  serving = await presented();
  assert.notEqual(serving.fingerprint256, short.fingerprint256);
  assert.equal(serving.fingerprint256, stored().fingerprint256);
  assert(serving.validToDate - Date.now() > 80 * DAY);
  assert.equal((await outside()).fingerprint256, serving.fingerprint256);
  await stop();

  // A renewal that fails keeps the certificate that still works.
  forget();
  authority.plan = [30 * DAY + 4000, "refuse"];
  log = await start();
  const kept = await presented();
  const failed = await logged(log, "CERTIFICATE RENEWAL FAILED");
  assert.match(failed, /ERROR \[tls\] CERTIFICATE RENEWAL FAILED: Let's Encrypt did not issue the certificate: .* Keeping the current certificate \(valid until \d{4}-.*Z\); trying again in an hour\.$/);
  assert.equal(authority.orders.at(-1).answered, true);
  assert.equal((await presented()).fingerprint256, kept.fingerprint256);
  assert.equal((await outside()).fingerprint256, kept.fingerprint256);
  assert.equal(stored().fingerprint256, kept.fingerprint256);
  await stop();

  // With no certificate to be had, the service still starts, on the self-signed one, and says so.
  forget();
  authority.plan = ["refuse"];
  log = await start();
  await logged(log, "CERTIFICATE PROBLEM: could not load a Let's Encrypt certificate for voice.test: Let's Encrypt did not issue the certificate");
  assert(log.some(line => line.includes(`Apps connect on port ${clientPort} (TLS, self-signed)`)));
  assert(!existsSync(join(data, "tls/voice.test.crt")));
  const fallback = await presented(null);
  assert.equal(fallback.fingerprint256, new X509Certificate(readFileSync(join(data, "tls/self-signed.crt"))).fingerprint256);
  await stop();
  console.log("Let's Encrypt certificates were ordered, kept, renewed and fallen back from");
} finally {
  if (child && child.exitCode === null) child.kill("SIGKILL");
  server.close();
  server.closeAllConnections();
  rmSync(dir, { recursive: true, force: true });
}
