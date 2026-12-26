import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

test('both installation paths only expose host-managed file operations', async () => {
  for (const dir of ['.', 'plugins/filesystem-local']) {
    const manifest = JSON.parse(readFileSync(join(dir, 'plugin.json'), 'utf8'));
    assert.equal(manifest.version, JSON.parse(readFileSync('package.json', 'utf8')).version);
    const { default: setup } = await import(new URL('../' + dir + '/' + manifest.main, import.meta.url).href);
    assert.deepEqual(setup({}, { action: 'describe' }), { name: 'Local folders' });
    assert.throws(() => setup({}, { action: 'request' }));
    const read = { type: 'filesystem', root: 'files', listing: true, contractOnly: true, mode: 'read' };
    const create = { ...read, mode: 'read-write', clientCreate: true };
    assert.deepEqual(manifest.permissions.required, [read]);
    assert.deepEqual(manifest.permissions.optional.map((option: {grants: unknown[]}) => option.grants),
      [[create], [{ ...create, clientModify: true }]]);
    assert.equal(manifest.modules, undefined);
  }
});
