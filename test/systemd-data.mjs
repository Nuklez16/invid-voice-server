// Run only by test/systemd-bridge.sh inside a disposable guest. Synthetic
// opaque records exercise storage preservation independently of client MLS.
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

if (readFileSync('/run/systemd/container', 'utf8').trim() !== 'systemd-nspawn' ||
    !process.argv[1].startsWith('/fixtures-probe/')) throw Error('Expected bridge guest');
const root = '/var/lib/invid-voice';
const path = root + '/voice.db';
const attachment = 'bridge-attachment';
const file = 'bridge-file';
if (process.argv[2] === 'seed') {
  const { Store } = await import('/opt/invid-voice/app/src/store.ts');
  const store = new Store(path);
  try {
    const channel = store.createChannel({ name: 'upgrade', kind: 'text' });
    const member = store.touchMember(91, 'fixture', null);
    const role = store.createRole({ name: 'Readers', permissions: [], colour: '#123456', mentionable: false, hoist: false });
    store.grantRole(member.id, role.id, 'fixture');
    store.setOverride(channel.id, role.id, [], ['text.send']);
    mkdirSync(root + '/files', { recursive: true });
    for (const id of [attachment, file]) writeFileSync(root + '/files/' + id, randomBytes(1024), { flag: 'wx', mode: 0o600 });
    const opaque = n => randomBytes(n).toString('base64url');
    const sealed = () => ({ epoch: 1, device: opaque(16), iv: opaque(12), ct: opaque(160) });
    store.addAttachment({ id: attachment, kind: 'file', type: 'application/octet-stream', name: 'encrypted', size: 1024 }, channel.id, member.id);
    store.addMessage(channel.id, member.id, sealed(), [attachment]);
    store.addFile({ id: file, channelId: channel.id, name: 'encrypted', meta: sealed(), size: 1024, uploader: member, createdAt: Date.now() });
  } finally {
    store.close();
  }
}
const db = new DatabaseSync(path, { readOnly: true });
const hash = createHash('sha256');
db.exec('BEGIN');
for (const table of ['channels', 'members', 'roles', 'member_roles', 'channel_overrides', 'messages', 'attachments', 'files']) {
  const rows = db.prepare('SELECT * FROM ' + table + ' ORDER BY rowid').all();
  if (!rows.length) throw Error('Empty fixture table ' + table);
  hash.update(JSON.stringify(rows));
}
const id = db.prepare("SELECT value FROM settings WHERE key='serverId'").get().value;
if (!id) throw Error('Missing server identity');
db.close();
hash.update(id);
for (const name of [attachment, file]) hash.update(readFileSync(root + '/files/' + name));
console.log(hash.digest('hex'));
