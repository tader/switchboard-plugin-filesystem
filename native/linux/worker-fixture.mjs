import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { copyFile, mkdir, mkdtemp, readFile, rename, rm, symlink, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const addon = resolve(process.argv[2]);
const scratch = await mkdtemp(join(process.cwd(), ".linux-folder-worker-"));
let worker;
try {
  const installation = join(scratch, "installation");
  const native = join(installation, "native");
  await mkdir(join(native, "modules"), { recursive: true });
  for (const file of ["client.ts", "worker.ts", "load.ts", "folder-settings.ts"]) {
    await copyFile(new URL("../" + file, import.meta.url), join(native, file));
  }
  const bytes = await readFile(addon);
  await writeFile(join(native, "modules/folders.node"), bytes);
  await writeFile(join(native, "manifest.json"), JSON.stringify({
    protocolVersion: 1,
    targets: [{
      platform: "linux", arch: process.arch, runtime: "linux-glibc", napiVersion: 8,
      module: "modules/folders.node", sha256: createHash("sha256").update(bytes).digest("hex"),
    }],
  }));
  const { spawnNativeFolderWorker } = await import(pathToFileURL(join(native, "client.ts")));
  const { nativeFolderSettings } = await import(pathToFileURL(join(native, "folder-settings.ts")));

  const root = join(scratch, "root");
  const parent = join(root, "parent");
  const privatePath = join(root, "private-ancestor", "secret");
  const project = join(parent, "project");
  await mkdir(privatePath, { recursive: true });
  await mkdir(project, { recursive: true });
  await symlink(project, join(root, "shortcut"), "dir");
  for (let index = 0; index < 55; index++) await mkdir(join(root, "sibling-" + index.toString().padStart(2, "0")));

  const options = { roots: [root], privatePaths: [privatePath] };
  worker = await spawnNativeFolderWorker(options);
  let settings = nativeFolderSettings(worker);
  let draft = new AbortController();
  const open = await settings.open({ signal: draft.signal });
  const locations = await settings.browse({ location: open.location, signal: draft.signal });
  const rootLocation = locations.children[0].location;
  assert.equal(locations.children[0].selectable, false);
  const first = await settings.browse({ location: rootLocation, signal: draft.signal });
  assert.equal(first.selection, undefined);
  assert.equal(first.children.length, 48);
  const second = await settings.browse({ location: rootLocation, cursor: first.nextCursor, signal: draft.signal });
  assert.equal(second.children.length, 9);
  assert.ok(![...first.children, ...second.children].some(child => child.name === "shortcut"));
  const privateAncestor = first.children.find(child => child.name === "private-ancestor");
  const privatePage = await settings.browse({ location: privateAncestor.location, signal: draft.signal });
  assert.deepEqual(privatePage.children, []);
  assert.equal(privatePage.selection, undefined);
  await assert.rejects(settings.browse({ location: privateAncestor.location, cursor: first.nextCursor, signal: draft.signal }));

  const parentPage = await settings.browse({
    location: first.children.find(child => child.name === "parent").location, signal: draft.signal,
  });
  const projectLocation = parentPage.children[0].location;
  const projectPage = await settings.browse({ location: projectLocation, signal: draft.signal });
  await assert.rejects(settings.prepare({ selection: projectPage.selection, allowWrite: true, signal: draft.signal }));
  const result = await settings.prepare({ selection: projectPage.selection, allowWrite: false, signal: draft.signal });
  const binding = JSON.parse(JSON.stringify(result.binding));
  assert.equal(binding.path, project);
  result.release();
  draft.abort();
  await worker.close();

  worker = await spawnNativeFolderWorker(options);
  settings = nativeFolderSettings(worker);
  draft = new AbortController();
  const reopened = await settings.open({ signal: draft.signal, currentBinding: binding });
  assert.equal(reopened.path, project);
  const reopenedLocations = await settings.browse({ location: reopened.location, signal: draft.signal });
  const reopenedRoot = await settings.browse({ location: reopenedLocations.children[0].location, signal: draft.signal });
  const movedParent = reopenedRoot.children.find(child => child.name === "parent").location;
  const retained = await settings.prepare({ currentBinding: binding, allowWrite: false, signal: draft.signal });
  assert.deepEqual(retained.binding, binding);
  retained.release();
  await rename(parent, parent + "-moved");
  await mkdir(project, { recursive: true });
  await assert.rejects(settings.browse({ location: movedParent, signal: draft.signal }));
  await assert.rejects(settings.prepare({ currentBinding: binding, allowWrite: false, signal: draft.signal }));
  draft.abort();
  console.log("Linux Node-API worker folder settings checks passed");
} finally {
  if (worker) await worker.close();
  await rm(scratch, { recursive: true, force: true });
}
