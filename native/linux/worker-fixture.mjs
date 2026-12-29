import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { chmod, chown, copyFile, mkdir, mkdtemp, readFile, rename, rm, stat, symlink, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const addon = resolve(process.argv[2]);
const scratch = await mkdtemp(join(process.cwd(), ".linux-folder-worker-"));
let worker;
const previousMask = process.umask(0o027);
try {
  const installation = join(scratch, "installation");
  const native = join(installation, "native");
  await mkdir(join(native, "modules"), { recursive: true });
  for (const file of ["client.ts", "worker.ts", "load.ts", "folder-settings.ts", "inline-publication.ts", "publication-recovery.ts"]) {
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
  await assert.rejects(spawnNativeFolderWorker({ roots: [scratch], privatePaths: [join(scratch, "absent-private")] }));
  const { nativeFolderSettings } = await import(pathToFileURL(join(native, "folder-settings.ts")));

  await mkdir(join(native, "windows"));
  await copyFile(new URL("../windows/publication.ts", import.meta.url), join(native, "windows", "publication.ts"));
  const { publishInline } = await import(pathToFileURL(join(native, "inline-publication.ts")));
  const { folderPublicationRecovery } = await import(pathToFileURL(join(native, "publication-recovery.ts")));
  const root = join(scratch, "root");
  const staging = join(scratch, "staging");
  await mkdir(staging, { mode: 0o700 });
  const parent = join(root, "parent");
  const privatePath = join(root, "private-ancestor", "secret");
  const project = join(parent, "project");
  await mkdir(privatePath, { recursive: true });
  await mkdir(project, { recursive: true });
  const primaryGroup = process.getegid();
  const destinationGroup = process.getgroups().find(group => group !== primaryGroup) ??
    (process.geteuid() === 0 ? primaryGroup + 1 : primaryGroup);
  await chown(project, process.geteuid(), destinationGroup);
  await chmod(project, 0o2770);
  await symlink(project, join(root, "shortcut"), "dir");
  for (let index = 0; index < 55; index++) await mkdir(join(root, "sibling-" + index.toString().padStart(2, "0")));

  const options = { roots: [join(scratch, "absent-public-root"), root], privatePaths: [privatePath, staging], stagingPath: staging };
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
  const makeContext = (checkAccess = async () => {}) => ({
    connection: { credentials: binding, managedFolder: { rootId: "root", allowWrite: true } },
    signal: new AbortController().signal, publicationId: randomBytes(32).toString("hex"), checkAccess,
  });
  const create = { rootId: "root", path: ["report.txt"], data: Buffer.from("published").toString("base64") };
  const denied = makeContext(async () => { throw Error("Access denied"); });
  await assert.rejects(publishInline(worker, "create", create, denied), /Access denied/);
  await assert.rejects(stat(join(project, "report.txt")), { code: "ENOENT" });

  const publishing = makeContext();
  const lostReply = { ...worker, async invoke(operation, input) {
    const value = await worker.invoke(operation, input);
    if (operation === "publication.publish") throw Error("Lost response after native rename");
    return value;
  }};
  await assert.rejects(publishInline(lostReply, "create", create, publishing), /outcome unavailable/);
  assert.equal(await readFile(join(project, "report.txt"), "utf8"), "published");
  const observed = await stat(join(project, "report.txt"), { bigint: true });
  assert.equal(observed.mode & 0o777n, 0o640n);
  assert.equal(observed.gid, BigInt(destinationGroup));
  await assert.rejects(publishInline(worker, "create", create, makeContext()), { code: "conflict" });
  await assert.rejects(publishInline(worker, "replace", create, makeContext()), /Native preparation outcome unavailable/);

  const interrupted = makeContext();
  await worker.invoke("publication.prepare", {
    currentBinding: binding, publicationId: interrupted.publicationId, disposition: "create",
    path: ["interrupted.txt"], data: Buffer.from("unpublished"),
  });
  result.release();
  draft.abort();
  await worker.close();
  const recover = folderPublicationRecovery(options);
  const proof = context => ({ publicationId: context.publicationId, currentBinding: binding });
  // Force the recovery worker to prove completion from the destination inode.
  await rm(join(staging, "completed-" + publishing.publicationId));
  assert.equal(await recover(proof(publishing)), "completed");
  assert.equal(await recover(proof(publishing)), "completed");
  assert.equal((await stat(join(project, "report.txt"), { bigint: true })).ino, observed.ino);
  const untouched = makeContext();
  assert.equal(await recover(proof(untouched)), "unresolved");
  assert.equal(await recover({ ...proof(untouched), neverDispatched: true }), "fenced");
  const orphan = join(staging, "stage-" + untouched.publicationId);
  await writeFile(orphan, "unverified");
  assert.equal(await recover({ ...proof(untouched), neverDispatched: true }), "unresolved");
  assert.equal(await readFile(orphan, "utf8"), "unverified");
  assert.equal(await recover(proof(interrupted)), "fenced");
  assert.equal(await recover(proof(interrupted)), "fenced");
  assert.equal(await recover(proof(denied)), "fenced");
  for (const context of [interrupted, denied]) {
    assert.equal((await stat(join(staging, "fence-confirmed-" + context.publicationId))).size > 0, true);
    await assert.rejects(stat(join(staging, "fenced-" + context.publicationId)), { code: "ENOENT" });
    await assert.rejects(stat(join(staging, "stage-" + context.publicationId)), { code: "ENOENT" });
  }
  await assert.rejects(stat(join(project, "interrupted.txt")), { code: "ENOENT" });

  worker = await spawnNativeFolderWorker(options);
  await assert.rejects(publishInline(worker, "create", create, publishing), /Native preparation outcome unavailable/);
  await assert.rejects(publishInline(worker, "create", { ...create, path: ["interrupted.txt"] }, interrupted),
    /Native preparation outcome unavailable/);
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
  process.umask(previousMask);
  await rm(scratch, { recursive: true, force: true });
}
