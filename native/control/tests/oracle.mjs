// Differential oracle for all aggregate override states and every scope.
import { Access, CHANNEL_KEYS, SERVER_KEYS, has } from "../../../src/permissions.ts";
for (const key of [...CHANNEL_KEYS, ...SERVER_KEYS]) {
  for (const initial of [false,true]) {
    const roles = ["everyone", "low", "high", "admin"].map((id,position) => ({
      id, position, permissions: id === "admin" ? ["*"] : !position && initial ? [key] : [],
    }));
    for (let bits = 0; bits < (CHANNEL_KEYS.includes(key) ? 64 : 1); bits++) {
      const overrides = ["everyone","low","high","removed"].map((target,i) => ({
        channelId:"base", target,
        allow: bits & (1 << (2*i)) || (target === "removed" && CHANNEL_KEYS.includes(key)) ? [key] : [],
        deny: bits & (2 << (2*i)) ? [key] : [],
      }));
      for (const held of [[],["low","high","removed"],["admin","high"]]) {
        const oracle = new Access(roles, new Map([[1,held]]), overrides, new Map([["child","base"]]));
        console.log(JSON.stringify({
          key,roles,held,overrides,
          highest: Number.isFinite(oracle.highest(1)) ? oracle.highest(1) : 4294967295,
          server: has(oracle.server(1),key),
          channel: CHANNEL_KEYS.includes(key) && oracle.can(1,"child",key),
        }));
      }
    }
  }
}
