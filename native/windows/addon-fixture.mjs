import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { isMainThread, Worker, workerData } from "node:worker_threads";

function exercise(modulePath) {
  const { protocolVersion, createHost } = createRequire(import.meta.url)(modulePath);
  assert.equal(protocolVersion, 1);
  const scratch = mkdtempSync(join(tmpdir(), "windows-folder-host-"));
  const visible = join(scratch, "Visible");
  const privateParent = join(scratch, "Restricted");
  const hidden = join(privateParent, "hidden.txt");
  let host;
  let reopened;
  try {
    mkdirSync(visible);
    mkdirSync(privateParent);
    writeFileSync(hidden, "private fixture");
    const options = { roots: [scratch], privatePaths: [hidden] };
    host = createHost(options);
    const browse = (worker, draft, location) => worker.invoke("folders.browse", { draft, location });
    const { location } = host.invoke("folders.open", { draft: "first" });
    const [root] = browse(host, "first", location).children;
    assert.equal(root.selectable, false);
    const { children, parent, selection } = browse(host, "first", root.location);
    assert.equal(parent, location);
    assert.equal(selection, undefined);
    const selectable = children.find((entry) => entry.name === "Visible");
    const browseOnly = children.find((entry) => entry.name === "Restricted");
    assert.equal(selectable?.selectable, true);
    assert.equal(browseOnly?.selectable, false);
    assert.deepEqual(browse(host, "first", browseOnly.location).children, []);
    assert.doesNotMatch(JSON.stringify({ root, children }), /hidden\.txt|[a-z]:\\|[Ii]dentity/);
    const prepare = (worker, draft, request, allowWrite = false) =>
      worker.invoke("folders.prepare", { draft, ...request, allowWrite });
    assert.throws(() => prepare(host, "first", { selection: browseOnly.location }), { code: "invalid_handle" });
    host.invoke("folders.open", { draft: "other" });
    assert.throws(() => browse(host, "other", root.location), { code: "invalid_handle" });
    assert.throws(() => browse(host, "first", visible), (error) => !error.message.includes(scratch));
    assert.throws(() => createHost({ ...options, privatePaths: [join(scratch, "missing")] }),
      { code: "source_unavailable" });
    const chosen = browse(host, "first", selectable.location).selection;
    assert.throws(() => prepare(host, "first", { selection: chosen }, true), { code: "write_unavailable" });
    const { pin, binding } = prepare(host, "first", { selection: chosen });
    assert.match(pin, /^[a-f0-9]{32}$/);
    const saved = JSON.parse(JSON.stringify(binding));
    assert.equal(saved.version, 1);
    assert.equal(saved.path, visible);
    assert.ok(saved.chain.every((identity) => /^[a-f0-9]{64}$/.test(identity)));
    const moved = join(scratch, "Moved");
    assert.throws(() => renameSync(visible, moved));
    host.invoke("folders.release", { draft: "other", pin });
    assert.throws(() => renameSync(visible, moved));
    host.invoke("folders.release", { draft: "first", pin });
    host.invoke("folders.closeDraft", { draft: "first" });
    assert.throws(() => browse(host, "first", chosen), { code: "invalid_handle" });
    host.close();

    reopened = createHost(options);
    const opening = reopened.invoke("folders.open", { draft: "retained", currentBinding: saved });
    assert.equal(opening.path, visible);
    assert.throws(() => prepare(reopened, "retained", { currentBinding: saved }, true),
      { code: "write_unavailable" });
    const retained = prepare(reopened, "retained", { currentBinding: saved });
    assert.deepEqual(retained.binding, saved);
    assert.notEqual(retained.pin, pin);
    assert.throws(() => renameSync(visible, moved));
    reopened.invoke("folders.closeDraft", { draft: "retained" });
    renameSync(visible, moved);
    mkdirSync(visible);
    const stale = reopened.invoke("folders.open", { draft: "stale", currentBinding: saved });
    assert.equal(stale.unavailable, true);
    assert.equal(stale.path, undefined);
    assert.equal(browse(reopened, "stale", stale.location).name, "Locations");
    assert.throws(() => prepare(reopened, "stale", { currentBinding: saved }), { code: "source_changed" });
    reopened.close();
    reopened.close();
    assert.throws(() => reopened.invoke("folders.open", { draft: "closed" }), { code: "source_unavailable" });
  } finally {
    host?.close();
    reopened?.close();
    rmSync(scratch, { recursive: true, force: true });
  }
}

if (isMainThread) {
  assert.equal(process.platform, "win32");
  assert.equal(process.argv.length, 3, "usage: node addon-fixture.mjs <compiled addon>");
  const worker = new Worker(new URL(import.meta.url), { workerData: resolve(process.argv[2]) });
  await new Promise((resolveWorker, reject) => {
    worker.once("error", reject);
    worker.once("exit", (code) => {
      if (code === 0) resolveWorker();
      else reject(Error(`Windows addon fixture worker exited with code ${code}`));
    });
  });
  console.log("Windows Node-API host fixture passed");
} else {
  exercise(workerData);
}
