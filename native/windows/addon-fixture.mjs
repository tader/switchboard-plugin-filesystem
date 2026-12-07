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
  let separate;
  try {
    mkdirSync(visible);
    mkdirSync(privateParent);
    writeFileSync(hidden, "private fixture");
    const options = { roots: [scratch], privatePaths: [hidden] };
    host = createHost(options);
    separate = createHost(options);
    const [root] = host.invoke("roots", {});
    assert.equal(root.selectable, false);
    const children = host.invoke("browse", { location: root.location });
    const selectable = children.find((entry) => entry.name === "Visible");
    const browseOnly = children.find((entry) => entry.name === "Restricted");
    assert.equal(selectable?.selectable, true);
    assert.equal(browseOnly?.selectable, false);
    assert.deepEqual(host.invoke("browse", { location: browseOnly.location }), []);
    assert.doesNotMatch(JSON.stringify({ root, children }), /hidden\.txt|[a-z]:\\|[Ii]dentity/);
    assert.throws(() => host.invoke("bind", { location: browseOnly.location }), { code: "invalid_handle" });
    assert.throws(() => separate.invoke("browse", { location: root.location }), { code: "invalid_handle" });
    assert.throws(() => host.invoke("browse", { location: visible }), (error) => !error.message.includes(scratch));
    assert.throws(() => createHost({ ...options, privatePaths: [join(scratch, "missing")] }),
      { code: "source_unavailable" });
    const pin = host.invoke("bind", { location: selectable.location });
    assert.match(pin.binding, /^[a-f0-9]{32}$/);
    const moved = join(scratch, "Moved");
    assert.throws(() => renameSync(visible, moved));
    host.invoke("release", { handle: pin.binding });
    renameSync(visible, moved);
    mkdirSync(visible);
    assert.throws(() => host.invoke("bind", { location: selectable.location }), { code: "source_changed" });
    host.invoke("release", { handle: selectable.location });
    assert.throws(() => host.invoke("browse", { location: selectable.location }), { code: "invalid_handle" });
    const held = host.invoke("browse", { location: root.location }).find((entry) => entry.name === "Visible");
    host.invoke("bind", { location: held.location });
    host.close();
    host.close();
    assert.throws(() => host.invoke("roots", {}), { code: "source_unavailable" });
    renameSync(visible, join(scratch, "AfterClose"));
  } finally {
    host?.close();
    separate?.close();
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
