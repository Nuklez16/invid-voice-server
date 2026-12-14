// Measure the existing SQLite wrapper and permission resolution on synthetic data.
import { performance } from "node:perf_hooks";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Store } from "../src/store.ts";
import { Access, type Role } from "../src/permissions.ts";

const folder = mkdtempSync(join(tmpdir(), "invid-control-"));
const store = new Store(join(folder, "voice.db"));
function batches(operation: () => boolean) {
  const samples = [];
  for (let i = 0; i < 110; i++) {
    const start = performance.now();
    for (let j = 0; j < 1000; j++) if (!operation()) throw Error("unexpected result");
    if (i >= 10) samples.push((performance.now() - start) * 1000);
  }
  samples.sort((a,b) => a - b);
  return { median_ns_per_call: samples[49], p99_batch_ns_per_call: samples[98] };
}
try {
  const roles: Role[] = store.roles();
  const snapshot = () => new Access(roles, new Map(), [
    { channelId: "a", target: "everyone", deny: ["text.send"], allow: [] },
  ], new Map([["thread", "a"]]));
  const cached = snapshot();
  console.log(JSON.stringify({
    sqlite_setting: batches(() => store.setting("serverName") === "Invid Voice Server"),
    cached: batches(() => !cached.can(1, "thread", "text.send")),
    fresh_snapshot: batches(() => snapshot().can(1, "thread", "voice.speak")),
  }, null, 2));
} finally {
  store.close();
  rmSync(folder, { recursive: true });
}
