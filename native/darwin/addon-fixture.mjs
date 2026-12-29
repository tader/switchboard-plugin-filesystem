import assert from 'node:assert/strict';
import { once } from 'node:events';
import { chmod, mkdir, mkdtemp, realpath, rename, rm, symlink } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { isMainThread, parentPort, Worker, workerData } from 'node:worker_threads';

const require = createRequire(import.meta.url);

if (!isMainThread) {
  const addon = require(workerData.module);
  assert.equal(addon.protocolVersion, 1);
  const host = addon.createHost(workerData.options);
  parentPort.on('message', ({ operation, input }) => {
    try {
      if (operation === 'close') {
        host.close();
        host.close();
        parentPort.postMessage({ closed: true });
        parentPort.close();
      } else {
        parentPort.postMessage({ value: host.invoke(operation, input) });
      }
    } catch (error) {
      parentPort.postMessage({ error: error.message });
    }
  });
} else {
  assert.ok(process.argv[2], 'Pass the compiled .node module path');
  assert.equal(process.platform, 'darwin');
  const root = await mkdtemp(join(await realpath(tmpdir()), 'switchboard-darwin-addon-'));
  const privatePath = join(root, 'Private');
  const eligible = join(root, 'Eligible');
  const many = join(root, 'Many');
  const workerOptions = { module: resolve(process.argv[2]), options: { roots: [root], privatePaths: [privatePath] } };
  const workers = new Set();

  function start() {
    const worker = new Worker(new URL(import.meta.url), { workerData: workerOptions });
    workers.add(worker);
    worker.once('exit', () => workers.delete(worker));
    return {
      async invoke(operation, input = {}) {
        const response = once(worker, 'message');
        worker.postMessage({ operation, input });
        const [result] = await response;
        if (result.error) throw new Error(result.error);
        return result.value;
      },
      async close() {
        const exited = once(worker, 'exit');
        const closed = once(worker, 'message');
        worker.postMessage({ operation: 'close' });
        assert.deepEqual((await closed)[0], { closed: true });
        assert.equal((await exited)[0], 0);
      },
    };
  }

  try {
    await Promise.all([
      mkdir(privatePath), mkdir(eligible), mkdir(many),
      mkdir(join(root, '.SWITCHBOARD-STAGING')), symlink(privatePath, join(root, 'Link')),
    ]);
    await Promise.all(Array.from({ length: 60 }, (_, i) => mkdir(join(many, `folder-${String(i).padStart(2, '0')}`))));
    const first = start();
    const draft = 'first';
    const opened = await first.invoke('folders.open', { draft });
    const volumes = await first.invoke('folders.browse', { draft, location: opened.location });
    assert.equal(volumes.children[0].selectable, false);
    const anchor = volumes.children[0].location;
    const listed = await first.invoke('folders.browse', { draft, location: anchor });
    assert.equal(listed.selection, undefined);
    assert.deepEqual(listed.children.map(child => child.name), ['Eligible', 'Many']);
    const manyHandle = listed.children[1].location;
    const firstPage = await first.invoke('folders.browse', { draft, location: manyHandle });
    assert.equal(firstPage.children.length, 48);
    const next = await first.invoke('folders.browse', { draft, location: manyHandle, cursor: firstPage.nextCursor });
    assert.equal(next.children.length, 12);
    assert.equal(next.nextCursor, undefined);
    await assert.rejects(first.invoke('folders.browse', { draft, location: anchor, cursor: firstPage.nextCursor }));
    await assert.rejects(first.invoke('folders.prepare', { draft, selection: anchor, allowWrite: false }));

    const selected = await first.invoke('folders.browse', { draft, location: listed.children[0].location });
    const prepared = await first.invoke('folders.prepare', { draft, selection: selected.selection, allowWrite: true });
    const persisted = JSON.parse(JSON.stringify(prepared.binding));
    assert.equal(persisted.path, eligible);
    assert.ok(!JSON.stringify(persisted).includes(prepared.pin));
    assert.notEqual(prepared.pin, selected.selection);
    await first.invoke('folders.release', { draft, pin: prepared.pin });
    await first.invoke('folders.closeDraft', { draft });
    await assert.rejects(first.invoke('folders.browse', { draft, location: anchor }));
    await first.close();

    const fresh = start();
    const retained = 'retained';
    const existing = await fresh.invoke('folders.open', { draft: retained, currentBinding: persisted });
    assert.equal(existing.path, eligible);
    await assert.rejects(fresh.invoke('folders.browse', { draft: retained, location: opened.location }));
    const rebound = await fresh.invoke('folders.prepare', { draft: retained, currentBinding: persisted, allowWrite: true });
    assert.deepEqual(rebound.binding, persisted);
    await fresh.invoke('folders.release', { draft: retained, pin: rebound.pin });

    // The test runner must run as an unprivileged service account.
    assert.notEqual(process.getuid(), 0);
    await chmod(eligible, 0o555);
    try {
      await assert.rejects(fresh.invoke('folders.prepare', { draft: retained, currentBinding: persisted, allowWrite: true }));
      const read = await fresh.invoke('folders.prepare', { draft: retained, currentBinding: persisted, allowWrite: false });
      assert.deepEqual(read.binding, persisted);
      await fresh.invoke('folders.release', { draft: retained, pin: read.pin });
    } finally { await chmod(eligible, 0o755); }

    const roots = await fresh.invoke('folders.browse', { draft: retained, location: existing.location });
    const children = await fresh.invoke('folders.browse', { draft: retained, location: roots.children[0].location });
    const beforeReplacement = await fresh.invoke('folders.browse', { draft: retained, location: children.children[0].location });
    await rename(eligible, join(root, 'Previous'));
    await mkdir(eligible);
    await assert.rejects(fresh.invoke('folders.prepare', {
      draft: retained, selection: beforeReplacement.selection, allowWrite: false,
    }));
    await assert.rejects(fresh.invoke('folders.prepare', { draft: retained, currentBinding: persisted, allowWrite: false }));
    const stale = await fresh.invoke('folders.open', { draft: 'stale', currentBinding: persisted });
    assert.equal(stale.unavailable, true);
    assert.equal(stale.path, undefined);
    await rename(privatePath, join(root, 'Moved-private'));
    await assert.rejects(fresh.invoke('folders.browse', { draft: 'stale', location: stale.location }));
    await fresh.invoke('folders.closeDraft', { draft: 'stale' });
    await fresh.invoke('folders.closeDraft', { draft: retained });
    await fresh.close();
    console.log('Darwin Node-API draft, paging, pin release, fresh-worker binding, stale identity and write denial passed');
  } finally {
    await Promise.all([...workers].map(worker => worker.terminate()));
    await rm(root, { force: true, recursive: true });
  }
}
