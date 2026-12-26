import { mkdtempSync, realpathSync, mkdirSync, rmSync, readFileSync, writeFileSync, copyFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';

if (!process.argv[3]) {
  for (const dir of ['.', 'plugins/filesystem-local'])
    execFileSync(process.execPath, [process.argv[1], process.argv[2], dir], { stdio: 'inherit' });
  process.exit(0);
}
const root = realpathSync(mkdtempSync(join(tmpdir(), 'folders-test-')));
const data = join(root, 'data');
process.env.SWITCHBOARD_DATA_DIR = data;
process.env.SWITCHBOARD_WATCH_PLUGINS = 'false';
const load = name => import(pathToFileURL(resolve(process.argv[2], 'server', name + '.ts')));
try {
  const folder = join(root, 'files');
  mkdirSync(folder, { mode: 0o700 });
  const dir = join(data, 'plugins', 'filesystem-local');
  mkdirSync(dir, { recursive: true });
  for (const file of ['plugin.json', 'isolated.ts']) copyFileSync(join(process.argv[3], file), join(dir, file));
  const manifest = JSON.parse(readFileSync(join(dir, 'plugin.json')));
  const { config } = await load('config');
  assert.equal(config.dataDir, data);
  (await load('crypto')).initKey();
  const database = await load('db');
  database.initDb();
  const { plugins } = await load('plugins/manager');
  const { createUser, createToken } = await load('users');
  const { startConnect } = await load('connections');
  const { contracts } = await load('contracts/routes');
  const { isolatedPackage, saveDecision, approve } = await load('plugins/sandbox/approval');
  const user = createUser('owner', 'admin');
  const pkg = isolatedPackage(dir, manifest);
  const id = manifest.id;
  saveDecision(id, approve(pkg, user.id, ['create', 'modify']));
  const stat = statSync(folder, { bigint: true });
  const entry = { plugin: id, user: user.id, source: 'manual', root: 'files', alias: 'test',
    path: folder, directoryId: stat.dev + ':' + stat.ino, listing: true, writable: true, clientCreate: true, clientModify: true };
  const policy = join(data, 'isolated-private', 'plugin-resources.json');
  writeFileSync(policy, JSON.stringify({ folders: [entry] }));
  await plugins.start();
  try {
    const method = plugins.service(id).authMethods[0];
    const features = method.fields.filter(f => f.key.startsWith('feature_'));
    assert.equal(features.length, 2);
    async function connect(level) {
      const config = { folder_files: 'test', list_files: true, create_files: level > 0, modify_files: level === 2 };
      if (level) config[features[level - 1].key] = true;
      const { connection } = await startConnect(user, { service: id, name: 'share-' + level, config });
      const { secret } = createToken(user.id, 'client-' + level, [connection.id]);
      return (op, key, data) => contracts.request('/connections/' + connection.id + '/contracts/v1/call', {
        method: 'POST', headers: { authorization: 'Bearer ' + secret, 'content-type': 'application/json' },
        body: JSON.stringify({ operation: 'filesystem.' + op, idempotencyKey: key,
          arguments: { rootId: 'files', path: ['example'], data } }),
      });
    }
    const reader = await connect(0), writer = await connect(1), editor = await connect(2);
    assert.equal((await reader('files.create', 'disabled', 'YQ==')).status, 403);
    assert.equal((await writer('files.create', 'first', 'YQ==')).status, 200);
    assert.equal((await writer('files.delete', 'denied')).status, 403);
    assert.equal((await editor('files.replace', 'second', 'Yg==')).status, 200);
    assert.equal((await (await reader('content.get')).json()).data, 'Yg==');
    assert.equal((await editor('files.delete', 'remove')).status, 200);
    writeFileSync(policy, '{"folders":[]}');
    assert.equal((await editor('files.delete', 'remove')).status, 403);
    console.log('Isolated folder permissions passed for', process.argv[3]);
  } finally { await plugins.stop(); database.db.close(); }
} finally { rmSync(root, { recursive: true, force: true }); }
