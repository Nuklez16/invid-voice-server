import { test } from "node:test";
import assert from "node:assert/strict";
import { checkGlibc } from "../packaging/compatibility.ts";

test("Debian packaging rejects newer libc requirements regardless of order", () => {
  const line = (v: string) => `  0x01: Name: GLIBC_${v}  Flags: none  Version: 12\n`;
  checkGlibc(line("2.2.5") + line("2.36") + line("2.9"));
  assert.throws(() => checkGlibc(line("2.38") + line("2.34")), /Debian 12/);
  assert.throws(() => checkGlibc(line("3.0")), /Debian 12/);
  // A weak requirement is one the program can run without.
  checkGlibc(line("2.34") + line("2.39").replace("none", "WEAK"));
  assert.throws(() => checkGlibc(""));
});
