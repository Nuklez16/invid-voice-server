// The certificate people's apps connect over. Three ways to get one:
//   self-signed  made here on first start; the app pins its fingerprint
//   acme         Let's Encrypt for a domain (HTTP-01, needs port 80)
//   files        a certificate and key the operator supplies

import { createHash, webcrypto, X509Certificate } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { isIP } from "node:net";
import { networkInterfaces } from "node:os";
import { join } from "node:path";
import * as x509 from "@peculiar/x509";
import { log } from "./log.ts";

export interface Certificate {
  cert: string;
  key: string;
  /** SHA-256 of the certificate, as the app shows it: AA:BB:… */
  fingerprint: string;
  /** "self-signed", "acme" or "files": what the app should expect. */
  mode: string;
  expiresAt: number;
}

export interface TlsSettings {
  mode: string;
  domain: string;
  acmeEmail: string;
  certFile: string;
  keyFile: string;
  publicIp: string;
}

const RENEW_BEFORE_MS = 30 * 24 * 3600_000;

export function fingerprintOf(pem: string): string {
  const der = new X509Certificate(pem).raw;
  return createHash("sha256").update(der).digest("hex").toUpperCase().match(/.{2}/g)!.join(":");
}

function describe(cert: string, key: string, mode: string): Certificate {
  return { cert, key, mode, fingerprint: fingerprintOf(cert), expiresAt: new X509Certificate(cert).validToDate.getTime() };
}

function localAddresses(): string[] {
  const found = new Set(["127.0.0.1", "::1"]);
  for (const list of Object.values(networkInterfaces())) {
    for (const address of list ?? []) found.add(address.address.split("%")[0]);
  }
  return [...found];
}

/** A ten-year certificate for this machine. The app trusts it by fingerprint. */
export async function makeSelfSigned(names: string[]): Promise<{ cert: string; key: string }> {
  const algorithm = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" };
  const keys = await webcrypto.subtle.generateKey(algorithm, true, ["sign", "verify"]);
  const notBefore = new Date(Date.now() - 24 * 3600_000);
  const notAfter = new Date(Date.now() + 3650 * 24 * 3600_000);
  const alternative = [...new Set(["localhost", ...names, ...localAddresses()])]
    .map((value) => ({ type: isIP(value) ? "ip" : "dns", value }) as const);
  const certificate = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: Buffer.from(webcrypto.getRandomValues(new Uint8Array(12))).toString("hex").replace(/^[89a-f]/, "7"),
    name: "CN=Invid Voice Server",
    notBefore,
    notAfter,
    signingAlgorithm: algorithm,
    keys,
    extensions: [
      new x509.BasicConstraintsExtension(false, undefined, true),
      new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature, true),
      new x509.ExtendedKeyUsageExtension(["1.3.6.1.5.5.7.3.1"]),
      new x509.SubjectAlternativeNameExtension(alternative),
    ],
  }, webcrypto as unknown as Parameters<typeof x509.X509CertificateGenerator.createSelfSigned>[1]);
  const pkcs8 = Buffer.from(await webcrypto.subtle.exportKey("pkcs8", keys.privateKey));
  const key = `-----BEGIN PRIVATE KEY-----\n${pkcs8.toString("base64").match(/.{1,64}/g)!.join("\n")}\n-----END PRIVATE KEY-----\n`;
  return { cert: certificate.toString("pem"), key };
}

async function selfSigned(dir: string, settings: TlsSettings): Promise<Certificate> {
  const certPath = join(dir, "self-signed.crt");
  const keyPath = join(dir, "self-signed.key");
  if (!existsSync(certPath) || !existsSync(keyPath)) {
    const made = await makeSelfSigned([settings.publicIp, settings.domain].filter(Boolean));
    writeFileSync(keyPath, made.key, { mode: 0o600 });
    writeFileSync(certPath, made.cert);
    log.info("tls", "Made a self-signed certificate");
  }
  return describe(readFileSync(certPath, "utf8"), readFileSync(keyPath, "utf8"), "self-signed");
}

/** Asks Let's Encrypt for a certificate, answering its check on port 80. */
async function orderFromAcme(dir: string, settings: TlsSettings): Promise<{ cert: string; key: string }> {
  const acme = (await import("acme-client")).default;
  const accountPath = join(dir, "acme-account.key");
  if (!existsSync(accountPath)) writeFileSync(accountPath, await acme.crypto.createPrivateKey(), { mode: 0o600 });
  const client = new acme.Client({ directoryUrl: acme.directory.letsencrypt.production, accountKey: readFileSync(accountPath) });
  const [key, csr] = await acme.crypto.createCsr({ commonName: settings.domain });

  const answers = new Map<string, string>();
  const challenge = createServer((request, response) => {
    const answer = answers.get(request.url ?? "");
    if (answer) response.writeHead(200, { "Content-Type": "text/plain" }).end(answer);
    else response.writeHead(404).end();
  });
  await new Promise<void>((resolve, reject) => {
    challenge.once("error", (error) => reject(new Error(`Port 80 is needed for the certificate check: ${error.message}`)));
    challenge.listen(80, resolve);
  });
  try {
    const cert = await client.auto({
      csr,
      email: settings.acmeEmail || undefined,
      termsOfServiceAgreed: true,
      challengePriority: ["http-01"],
      challengeCreateFn: async (_authz, item, keyAuthorization) => {
        answers.set(`/.well-known/acme-challenge/${item.token}`, keyAuthorization);
      },
      challengeRemoveFn: async (_authz, item) => {
        answers.delete(`/.well-known/acme-challenge/${item.token}`);
      },
    });
    return { cert: cert.toString(), key: key.toString() };
  } finally {
    challenge.close();
  }
}

async function fromAcme(dir: string, settings: TlsSettings): Promise<Certificate> {
  if (!settings.domain) throw new Error("A domain is needed for a Let's Encrypt certificate.");
  const certPath = join(dir, `${settings.domain}.crt`);
  const keyPath = join(dir, `${settings.domain}.key`);
  if (existsSync(certPath) && existsSync(keyPath)) {
    const current = describe(readFileSync(certPath, "utf8"), readFileSync(keyPath, "utf8"), "acme");
    if (current.expiresAt - Date.now() > RENEW_BEFORE_MS) return current;
  }
  log.info("tls", `Requesting a certificate for ${settings.domain} from Let's Encrypt`);
  const made = await orderFromAcme(dir, settings);
  writeFileSync(keyPath, made.key, { mode: 0o600 });
  writeFileSync(certPath, made.cert);
  return describe(made.cert, made.key, "acme");
}

/**
 * The certificate to serve. A mode that cannot be satisfied falls back to the
 * self-signed certificate, so the server still starts and the panel can show
 * what went wrong (`problem`).
 */
export async function loadCertificate(dataDir: string, settings: TlsSettings): Promise<Certificate & { problem: string }> {
  const dir = join(dataDir, "tls");
  mkdirSync(dir, { recursive: true });
  try {
    if (settings.mode === "acme") return { ...(await fromAcme(dir, settings)), problem: "" };
    if (settings.mode === "files") {
      if (!settings.certFile || !settings.keyFile) throw new Error("Set both the certificate file and the key file.");
      return { ...describe(readFileSync(settings.certFile, "utf8"), readFileSync(settings.keyFile, "utf8"), "files"), problem: "" };
    }
    return { ...(await selfSigned(dir, settings)), problem: "" };
  } catch (error) {
    const problem = (error as Error).message;
    const wanted = settings.mode === "acme" ? `a Let's Encrypt certificate for ${settings.domain || "(no domain)"}` : "the configured certificate files";
    // Loud on purpose: apps that expect a trusted certificate will now refuse to connect.
    log.error("tls", `CERTIFICATE PROBLEM: could not load ${wanted}: ${problem}`);
    log.error("tls", "Serving the self-signed certificate instead. Apps that connect by domain will refuse it until this is fixed; see the panel's Overview.");
    return { ...(await selfSigned(dir, settings)), problem };
  }
}

/** Milliseconds until an ACME certificate should be renewed, or null. */
export function renewIn(certificate: Certificate): number | null {
  if (certificate.mode !== "acme") return null;
  return Math.max(certificate.expiresAt - RENEW_BEFORE_MS - Date.now(), 60_000);
}
