// Checks the signed public package metadata against both reviewed build artifacts.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { readFeed, UPDATE_ORIGIN } from '../src/updater.ts';

const directory = process.argv[2];
const text = process.env.SIGNED_FIXTURE;
const { version, packages } = readFeed(text);
assert.equal(version, '1.12.0');
for (const [key, suffix] of [['win-x64', '.zip'], ['linux-x64', '.tar.gz']]) {
  const name = `invid-voice-server-${version}-${key}${suffix}`;
  const bytes = readFileSync(join(directory, name));
  assert.equal(packages[key]?.url, `${UPDATE_ORIGIN}${version}/${name}`);
  assert.equal(packages[key].size, bytes.length);
  assert.equal(packages[key].sha256, createHash('sha256').update(bytes).digest('hex'));
}
writeFileSync(join(directory, 'fixture.json'), text, { flag: 'wx', mode: 0o600 });
