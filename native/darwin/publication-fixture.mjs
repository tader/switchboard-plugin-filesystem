import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { execFileSync } from "node:child_process";
import { once } from "node:events";
import { chmod, link, mkdir, mkdtemp, readFile, readdir, realpath, rename, rm, stat, symlink, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { isMainThread, parentPort, Worker, workerData } from "node:worker_threads";
import { publishInline } from "./publication.ts";

if (!isMainThread) {
  const { createHost, protocolVersion } = createRequire(import.meta.url)(workerData.module);
  assert.equal(protocolVersion, 1);
  const host = createHost(workerData.options);
  parentPort.on("message", ({ operation, input }) => {
    try {
      if (operation === "close") {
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
  assert.ok(process.argv[2], "Pass the compiled .node module path");
  assert.equal(process.platform, "darwin");
  const base = await mkdtemp(join(await realpath(tmpdir()), "switchboard-darwin-publication-"));
  const root = join(base, "managed");
  const staging = join(base, "private-stage");
  const target = join(root, "target");
  const options = { roots: [root], privatePaths: [staging], stagingPath: staging };
  const workers = new Set();

  function start() {
    const thread = new Worker(new URL(import.meta.url), { workerData: { module: resolve(process.argv[2]), options } });
    workers.add(thread);
    thread.once("exit", () => workers.delete(thread));
    return {
      async invoke(operation, input) {
        const response = once(thread, "message");
        thread.postMessage({ operation, input });
        const [result] = await response;
        if (result.error) throw Error(result.error);
        return result.value;
      },
      async close() {
        const exited = once(thread, "exit");
        const response = once(thread, "message");
        thread.postMessage({ operation: "close" });
        assert.deepEqual((await response)[0], { closed: true });
        assert.equal((await exited)[0], 0);
      },
    };
  }

  try {
    await Promise.all([mkdir(root), mkdir(staging, { mode: 0o700 })]);
    const setup = start();
    const draft = "setup";
    const top = await setup.invoke("folders.open", { draft });
    const listing = await setup.invoke("folders.browse", { draft, location: top.location });
    const selected = await setup.invoke("folders.browse", { draft, location: listing.children[0].location });
    const binding = await setup.invoke("folders.prepare", { draft, selection: selected.selection, allowWrite: true });
    await setup.invoke("folders.release", { draft, pin: binding.pin });
    await setup.invoke("folders.closeDraft", { draft });
    await setup.close();

    const worker = start();
    const connection = {
      credentials: JSON.parse(JSON.stringify(binding.binding)),
      managedFolder: { rootId: "root", allowWrite: true, revision: "saved-revision" },
    };
    const signal = new AbortController().signal;
    const args = { path: ["target"], rootId: "root", data: Buffer.from("published").toString("base64") };
    const context = (checkAccess = async () => {}) => ({ connection, signal, checkAccess, publicationId: randomBytes(32).toString("hex") });
    const exists = path => stat(path).then(() => true, error => { if (error.code === "ENOENT") return false; throw error; });

    let calls = 0;
    await assert.rejects(publishInline(worker, "create", args, context(async () => {
      calls++;
      assert.equal(await exists(target), false);
      assert.equal((await readdir(staging)).length, 1);
      throw Error("Access denied by core");
    })), /Access denied by core/);
    assert.equal(calls, 1);
    assert.equal(await exists(target), false);
    assert.deepEqual(await readdir(staging), []);

    assert.deepEqual(await publishInline(worker, "create", args, context()), { status: "accepted" });
    assert.equal(await readFile(target, "utf8"), "published");
    await assert.rejects(publishInline(worker, "create", args, context()), { code: "conflict", definitive: true });
    await chmod(target, 0o640);
    const replacement = { ...args, data: Buffer.from("replacement").toString("base64") };
    assert.deepEqual(await publishInline(worker, "replace", replacement, context()), { status: "accepted" });
    assert.equal(await readFile(target, "utf8"), "replacement");
    assert.equal((await stat(target)).mode & 0o777, 0o640);

    execFileSync("/bin/chmod", ["+a", "everyone deny delete", target]);
    try {
      const aclBefore = execFileSync("/bin/ls", ["-lde", target], { encoding: "utf8" }).split("\n").slice(1);
      await assert.rejects(publishInline(worker, "replace", args, context()), { definitive: true });
      const aclAfter = execFileSync("/bin/ls", ["-lde", target], { encoding: "utf8" }).split("\n").slice(1);
      assert.deepEqual(aclAfter, aclBefore);
      assert.ok(aclAfter.join("").includes("everyone deny delete"));
      assert.equal(await readFile(target, "utf8"), "replacement");
    } finally { execFileSync("/bin/chmod", ["-N", target]); }

    await link(target, join(root, "hardlink"));
    await assert.rejects(publishInline(worker, "replace", args, context()), { definitive: true });
    await symlink(staging, join(root, "private-alias"));
    await assert.rejects(publishInline(worker, "create", { ...args, path: ["private-alias", "escape"] }, context()), { definitive: true });
    assert.equal(await exists(join(staging, "escape")), false);
    const nested = join(root, "nested");
    await mkdir(nested);
    await assert.rejects(publishInline(worker, "create", { ...args, path: ["nested", "target"] }, context(async () => {
      await rename(nested, join(root, "formerly-nested"));
      await mkdir(nested);
    })), { definitive: true });
    assert.equal(await exists(join(nested, "target")), false);
    assert.equal(await exists(join(root, "formerly-nested", "target")), false);

    const missing = { ...args, path: ["ambiguous"] };
    const dropFinalReply = {
      async invoke(operation, input) {
        const outcome = await worker.invoke(operation, input);
        if (operation === "publication.publish") {
          assert.deepEqual(outcome, { status: "accepted" });
          throw Error("Simulated loss of worker reply");
        }
        return outcome;
      },
    };
    await assert.rejects(publishInline(dropFinalReply, "create", missing, context()), error => {
      assert.equal(error.definitive, undefined);
      assert.match(error.message, /outcome unavailable/);
      return true;
    });
    assert.equal(await readFile(join(root, "ambiguous"), "utf8"), "published");
    assert.deepEqual(await readdir(staging), []);
    await worker.close();
    console.log("Darwin inline publication passed: access denial, atomic create and replacement, ACL/containment, and ambiguous reply");
  } finally {
    await Promise.all([...workers].map(worker => worker.terminate()));
    await rm(base, { recursive: true, force: true });
  }
}
