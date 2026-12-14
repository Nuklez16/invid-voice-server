// Installer preflight. Never call Store here because it seeds and migrates on open.
import { DatabaseSync } from "node:sqlite";
import { createPrivateKey, X509Certificate } from "node:crypto";
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { SCHEMA } from "./store.ts";
import { checkUpgradePath, compareVersions } from "./updater.ts";

export function checkVersions(installed: string | undefined, target: string): void {
  if (installed === undefined) {
    if (compareVersions(target, "1.0.0") !== 0) throw Error("Install 1.0.0 first.");
    return;
  }
  if (compareVersions(target, installed) < 0) throw Error("Refusing an in-place downgrade.");
  checkUpgradePath(installed, target);
}

export function checkTree(root: string): void {
  const todo = [root];
  while (todo.length) {
    const path = todo.pop()!;
    const stat = lstatSync(path);
    if (stat.isDirectory()) {
      for (const entry of readdirSync(path)) todo.push(join(path, entry));
    } else if (!stat.isFile() || stat.nlink !== 1) {
      throw Error("Upgrade requires ordinary data files without links.");
    }
  }
}

export function checkData(root: string): void {
  checkTree(root);
  const db = new DatabaseSync(join(root, "voice.db"), { readOnly: true });
  try {
    db.exec("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN");
    const version = Number(db.prepare("PRAGMA user_version").get()?.user_version);
    if (!Number.isInteger(version) || version < 1 || version > SCHEMA.length)
      throw Error("Unsupported database version.");
    if (db.prepare("PRAGMA integrity_check").get()?.integrity_check !== "ok" ||
        db.prepare("PRAGMA foreign_key_check").get()) throw Error("Database integrity check failed.");
    const setting = db.prepare("SELECT value FROM settings WHERE key=?");
    if (!setting.get("serverId")?.value) throw Error("Missing server ID.");
    if ((setting.get("tlsMode")?.value ?? "self-signed") === "self-signed") {
      const cert = new X509Certificate(readFileSync(join(root, "tls", "self-signed.crt")));
      const key = createPrivateKey(readFileSync(join(root, "tls", "self-signed.key")));
      if (!cert.checkPrivateKey(key)) throw Error("Server certificate and private key do not match.");
    }
  } finally {
    db.close();
  }
}

if (import.meta.main) {
  const [action, first, second] = process.argv.slice(2);
  if (action === "version") checkVersions(second, first);
  else if (action === "data") checkData(first);
  else if (action === "tree") checkTree(first);
  else throw Error("Unknown upgrade check.");
}
