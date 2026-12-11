import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cp, mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { test } from "node:test";
import { loadNativeFolderHost, resolveNativeFolderModule } from "../native/load.ts";

test("native module selection verifies runtime, ABI and pinned bytes before loading", async t => {
  const dir = await mkdtemp(join(tmpdir(), "native-folder-package-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await mkdir(join(dir, "native/modules"), { recursive: true });
  const binary = join(dir, "native/modules/folder.node");
  const manifest = join(dir, "native/manifest.json");
  const bytes = "synthetic addon bytes";
  const target = {
    platform: process.platform, arch: process.arch, runtime: process.platform === "linux" ? "linux-glibc" : process.platform,
    napiVersion: Number(process.versions.napi), module: "modules/folder.node",
    sha256: createHash("sha256").update(bytes).digest("hex"),
  };
  const publish = (targets: typeof target[], protocolVersion = 1) =>
    writeFile(manifest, JSON.stringify({ protocolVersion, targets }));
  await assert.rejects(resolveNativeFolderModule(dir), /ENOENT/);
  await publish([target], 2);
  await assert.rejects(resolveNativeFolderModule(dir), /protocol unavailable/);
  await publish([target, target]);
  await assert.rejects(resolveNativeFolderModule(dir), /target unavailable/);
  await publish([{ ...target, napiVersion: target.napiVersion + 1 }]);
  await assert.rejects(resolveNativeFolderModule(dir), /target unavailable/);
  await publish([{ ...target, module: "../outside.node" }]);
  await assert.rejects(resolveNativeFolderModule(dir), /target unavailable/);
  await publish([target]);
  await writeFile(binary, "different bytes");
  await assert.rejects(resolveNativeFolderModule(dir), /digest mismatch/);
  await writeFile(binary, bytes);
  assert.match(await resolveNativeFolderModule(dir), /folder\.node$/);
  await assert.rejects(loadNativeFolderHost(dir, {}), { code: "ERR_DLOPEN_FAILED" });
  if (process.platform !== "win32") {
    const outside = join(dir, "outside.node");
    await writeFile(outside, bytes);
    await rm(binary);
    await symlink(outside, binary);
    await assert.rejects(resolveNativeFolderModule(dir), /package unavailable/);
  }
});

test("the worker uses its own package generation and denies absent artifacts", async t => {
  const dir = await mkdtemp(join(tmpdir(), "native-folder-worker-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await mkdir(join(dir, "native"));
  for (const file of ["client.ts", "worker.ts", "load.ts"]) {
    await cp(new URL("../native/" + file, import.meta.url), join(dir, "native", file));
  }
  const { spawnNativeFolderWorker } = await import(pathToFileURL(join(dir, "native", "client.ts")).href);
  await assert.rejects(spawnNativeFolderWorker({}), /worker unavailable/);
});

test("the folder settings adapter keeps each draft and publication pin on its owning worker", async () => {
  const { nativeFolderSettings } = await import("../native/folder-settings.ts");
  const calls: { operation: string; input: any }[] = [];
  let active = true;
  const settings = nativeFolderSettings({
    assertCurrent() { if (!active) throw Error("Generation retired"); },
    invoke(operation, input) {
      calls.push({ operation, input });
      if (operation === "folders.open") return { location: "root" };
      if (operation === "folders.browse") return { name: "Folder", children: [], selection: "selection" };
      if (operation === "folders.prepare") return { binding: { identity: "native-id" }, pin: "pin" };
    },
    close() { active = false; },
  });
  const first = new AbortController();
  const second = new AbortController();
  const location = await settings.open({ signal: first.signal });
  await settings.open({ signal: second.signal });
  assert.notEqual(calls[0].input.draft, calls[1].input.draft);
  const page = await settings.browse({ location: location.location, signal: first.signal });
  const prepared = await settings.prepare({ selection: page.selection!, allowWrite: false, signal: first.signal });
  assert.deepEqual(prepared.binding, { identity: "native-id" });
  prepared.assertCurrent();
  first.abort();
  assert.throws(prepared.assertCurrent);
  prepared.release();
  assert.equal(calls.at(-2)?.operation, "folders.closeDraft");
  assert.equal(calls.at(-1)?.operation, "folders.release");
  assert.equal(calls.at(-1)?.input.pin, "pin");
  assert.equal(calls.at(-1)?.input.draft, calls[0].input.draft);
  active = false;
  await assert.rejects(settings.browse({ location: "root", signal: second.signal }), /retired/);
});

test("inline adapters pass the core admission ID to native and keep a lost reply ambiguous", async () => {
  const { publishInline } = await import("../native/darwin/publication.ts");
  const { replaceWindowsFile } = await import("../native/windows/publication.ts");
  const publicationId = "a".repeat(64);
  const binding = { identity: "native-id" };
  const managedFolder = { rootId: "root", revision: "saved", allowWrite: true };
  const calls: string[] = [];
  const admissionIds: string[] = [];
  const worker = {
    assertCurrent() {},
    close() {},
    invoke(operation: string, input: unknown) {
      calls.push(operation);
      admissionIds.push((input as { publicationId: string }).publicationId);
      if (operation === "publication.prepare") return { stage: publicationId };
      if (operation === "publication.discard") return {};
      throw Error("Worker reply lost");
    },
  };
  const context = {
    publicationId, connection: { managedFolder, credentials: binding }, signal: new AbortController().signal,
    async checkAccess() { calls.push("authorize"); },
  };
  const args = { rootId: managedFolder.rootId, path: ["target"], data: "" };
  await assert.rejects(publishInline(worker, "create", args, context), /outcome unavailable/);
  assert.deepEqual(calls.splice(0), ["publication.prepare", "authorize", "publication.publish"]);
  await assert.rejects(publishInline(worker, "create", args, {
    ...context, async checkAccess() { throw Error("Denied"); },
  }), /Denied/);
  assert.deepEqual(calls.splice(0), ["publication.prepare", "publication.discard"]);
  assert.deepEqual(await replaceWindowsFile(worker, context, {
    rootId: managedFolder.rootId, revision: managedFolder.revision, name: "target", bytes: Buffer.alloc(0),
  }), { status: "uncertain" });
  assert.deepEqual(calls, ["authorize", "publication.replace"]);
  assert.deepEqual(admissionIds, Array(5).fill(publicationId));
});

test("reconciliation looks up the original private binding without publishing again", async () => {
  const { folderPublicationRecovery } = await import("../native/publication-recovery.ts");
  const publicationId = "b".repeat(64);
  const binding = { identity: "original-native-id" };
  const requests: { operation: string; input: unknown }[] = [];
  let closed = 0;
  const worker = {
    assertCurrent() {},
    close() { closed++; },
    invoke(operation: string, input: unknown) {
      requests.push({ operation, input });
      return requests.length === 1 ? { state: "completed" } : "fenced";
    },
  };
  assert.equal(await folderPublicationRecovery({}, "darwin", async () => worker)({ publicationId, currentBinding: binding }), "completed");
  assert.equal(await folderPublicationRecovery({}, "win32", async () => worker)({ publicationId, currentBinding: binding }), "fenced");
  assert.equal(await folderPublicationRecovery({}, "win32", async () => ({
    ...worker, close() { throw Error("No acknowledgment"); },
  }))({ publicationId, currentBinding: binding }), "unresolved");
  assert.equal(closed, 2);
  assert.deepEqual(requests, [
    { operation: "publication.reconcile", input: { publicationId, currentBinding: binding } },
    { operation: "publication.reconcile", input: { publicationId, binding } },
    { operation: "publication.reconcile", input: { publicationId, binding } },
  ]);
});
