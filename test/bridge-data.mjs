// Run only by the Windows and Debian bridge tests inside a disposable guest. Synthetic
// opaque records exercise storage preservation independently of client MLS.
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

import { basename, dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';

const [action, snapshot] = process.argv.slice(2);
if (action && !['seed', 'backup'].includes(action)) throw Error('Unexpected probe mode');
let root, program;
if (process.platform === 'win32') {
  // The installer test creates this directory only after rejecting existing installations.
  const dir = dirname(process.argv[1]);
  if (dirname(dir) !== process.env.ProgramFiles || !/^InvidBridgeTest-[a-f0-9]{32}$/.test(basename(dir))) {
    throw Error('Expected disposable Windows bridge guest');
  }
  program = join(process.env.ProgramFiles, 'Invid Voice Server');
  root = join(process.env.ProgramData, 'InvidVoice');
} else {
  if (readFileSync('/run/systemd/container', 'utf8').trim() !== 'systemd-nspawn' ||
      !process.argv[1].startsWith('/fixtures-probe/')) throw Error('Expected bridge guest');
  program = '/opt/invid-voice';
  root = '/var/lib/invid-voice';
}
if (action === 'backup') {
  if (dirname(snapshot) !== dirname(root) || !basename(snapshot).startsWith(basename(root) + '-before-upgrade')) {
    throw Error('Expected pre-upgrade snapshot');
  }
  root = join(snapshot, 'data');
}
const path = join(root, 'voice.db');
const attachment = 'bridge-attachment';
const file = 'bridge-file';
if (action === 'seed') {
  if (!['0.5.4', '1.0.0'].includes(readFileSync(join(program, 'VERSION'), 'utf8').trim())) throw Error('Expected legacy install');
  const { Store } = await import(pathToFileURL(join(program, 'app', 'src', 'store.ts')).href);
  const store = new Store(path);
  try {
    const channel = store.createChannel({ name: 'upgrade', kind: 'text' });
    const member = store.touchMember(91, 'fixture', null);
    store.markLeft(member.id);
    // Still connected when the old server stopped, so no leave is recorded.
    store.touchMember(92, 'connected', null);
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
  let rows = db.prepare('SELECT * FROM ' + table + ' ORDER BY rowid').all();
  if (!rows.length) throw Error('Empty fixture table ' + table);
  // Schema steps 12 (1.3.0), 13 (1.4.0) and 19 give every role's holders the
  // new Create polls, Watch together and Use commands permissions by adding
  // them to the everyone role; nothing else may change.
  if (table === 'roles') rows = rows.map(row => ({ ...row, permissions: JSON.stringify(JSON.parse(row.permissions).filter(key => !['poll.create', 'watch.start', 'command.use'].includes(key))) }));
  // Schema step 19 adds `command`, the bot's command a message asks for. No
  // message stored before it has one; nothing else may change.
  if (table === 'messages') rows = rows.map(({ command, ...row }) => {
    if (command !== undefined && command !== null) throw Error('A stored message became a command');
    return row;
  });
  // From 1.7.0 the server records a leave at startup for whoever was still
  // connected when it stopped. Member 92 may gain that time and nothing else;
  // member 91, who left before, has to stay exactly as stored.
  // Schema step 18 (1.13.0) adds `kind`, which says a person from a webhook.
  // Everyone stored before it has to be a person; nothing else may change.
  if (table === 'members') rows = rows.map(({ kind, ...row }) => {
    if (kind !== undefined && kind !== 'user') throw Error('A stored member became something other than a person');
    if (row.id !== 92 || row.left_at === null) return row;
    if (row.left_at < row.last_seen) throw Error('A leave was recorded before the last connection');
    return { ...row, left_at: null };
  });
  hash.update(JSON.stringify(rows));
}
const id = db.prepare("SELECT value FROM settings WHERE key='serverId'").get().value;
if (!id) throw Error('Missing server identity');
db.close();
hash.update(id);
for (const name of [attachment, file]) hash.update(readFileSync(root + '/files/' + name));
console.log(hash.digest('hex'));
