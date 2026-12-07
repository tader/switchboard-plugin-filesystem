import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { linkSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Worker } from "node:worker_threads";
import { replaceWindowsFile } from "./publication.ts";

const modulePath = resolve(process.argv[2]);
const { createHost } = createRequire(import.meta.url)(modulePath);
const scratch = mkdtempSync(join(tmpdir(), "windows-publication-"));
const stage = join(scratch, ".switchboard-staging");
const target = join(scratch, "target.txt");
const options = { roots: [scratch], privatePaths: [] };
let host;

async function reconcileInFreshWorker(binding, publicationId) {
  const worker = new Worker(`
    const { parentPort, workerData } = require("node:worker_threads");
    const host = require(workerData.modulePath).createHost(workerData.options);
    try { parentPort.postMessage(host.invoke("publication.reconcile", workerData.request)); }
    finally { host.close(); }
  `, { eval: true, workerData: { modulePath, options, request: { binding, publicationId } } });
  const result = once(worker, "message");
  const exited = once(worker, "exit");
  const [[outcome], [code]] = await Promise.all([result, exited]);
  assert.equal(code, 0);
  return outcome;
}

async function holdWithoutDeleteSharing(path) {
  const command = `
    $ErrorActionPreference = 'Stop'
    $file = [IO.File]::Open($env:FIXTURE_LOCK_TARGET, 'Open', 'Read', 'ReadWrite')
    try { [Console]::WriteLine('ready'); [void][Console]::ReadLine() }
    finally { $file.Dispose() }
  `;
  const child = spawn("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", command], {
    env: { ...process.env, FIXTURE_LOCK_TARGET: path },
    stdio: ["pipe", "pipe", "inherit"],
  });
  const exited = once(child, "exit");
  try {
    const output = once(child.stdout, "data").then(([data]) => String(data).trim());
    assert.equal(await Promise.race([output, exited.then(() => "exited")]), "ready");
  } catch (error) {
    child.stdin.end();
    await exited;
    throw error;
  }
  return async () => {
    child.stdin.end();
    assert.deepEqual(await exited, [0, null]);
  };
}

try {
  mkdirSync(stage);
  writeFileSync(target, "before");
  const sid = execFileSync("whoami.exe", ["/user", "/fo", "csv", "/nh"], { encoding: "utf8" })
    .match(/S-1-(?:\d+-)+\d+/)?.[0];
  assert.ok(sid);
  const acl = (path, ...args) => execFileSync("icacls.exe", [path, ...args], { encoding: "utf8" });
  acl(stage, "/inheritance:r", "/grant:r", `*${sid}:(OI)(CI)F`);
  acl(target, "/inheritance:r", "/grant:r", `*${sid}:F`);
  const originalAcl = acl(target);
  host = createHost(options);
  const draft = "publication-fixture";
  const initial = host.invoke("folders.open", { draft });
  const [root] = host.invoke("folders.browse", { draft, location: initial.location }).children;
  const { selection } = host.invoke("folders.browse", { draft, location: root.location });
  const { binding, pin } = host.invoke("folders.prepare", { draft, selection, allowWrite: false });
  host.invoke("folders.release", { draft, pin });
  host.invoke("folders.closeDraft", { draft });

  const scope = { rootId: "root", revision: "saved" };
  const input = { ...scope, name: "target.txt", bytes: Buffer.from("after") };
  const context = {
    connection: { managedFolder: { ...scope, allowWrite: true }, credentials: binding },
    signal: new AbortController().signal,
    publicationId: randomBytes(32).toString("hex"),
    async checkAccess() {},
  };
  let dispatched = false;
  const bypass = { invoke() { dispatched = true; throw Error("unexpected dispatch"); } };
  await assert.rejects(replaceWindowsFile(bypass, {
    ...context,
    async checkAccess() { throw Error("revoked"); },
  }, input), /revoked/);
  assert.equal(dispatched, false);
  assert.equal(readFileSync(target, "utf8"), "before");
  assert.deepEqual(readdirSync(stage), []);

  await assert.rejects(replaceWindowsFile(bypass, context, { ...input, revision: "different" }),
    { code: "permission_denied", definitive: true });
  assert.equal(dispatched, false);
  const stale = structuredClone(binding);
  stale.chain[stale.chain.length - 1] = "0".repeat(64);
  await assert.rejects(replaceWindowsFile(host, { ...context, connection: { ...context.connection, credentials: stale } }, input),
    { code: "source_unavailable", definitive: true });
  const alias = join(scratch, "alias.txt");
  linkSync(target, alias);
  await assert.rejects(replaceWindowsFile(host, { ...context, publicationId: randomBytes(32).toString("hex") }, input), { code: "source_unavailable", definitive: true });
  assert.equal(readFileSync(alias, "utf8"), "before");
  unlinkSync(alias);
  acl(stage, "/inheritance:e");
  await assert.rejects(replaceWindowsFile(host, { ...context, publicationId: randomBytes(32).toString("hex") }, input), { code: "source_unavailable", definitive: true });
  assert.equal(readFileSync(target, "utf8"), "before");
  acl(stage, "/inheritance:r", "/grant:r", `*${sid}:(OI)(CI)F`);

  assert.deepEqual(await replaceWindowsFile(host, context, input), { status: "accepted" });
  assert.equal(readFileSync(target, "utf8"), "after");
  assert.equal(acl(target), originalAcl);
  assert.deepEqual(readdirSync(stage), [`evidence-${context.publicationId}`]);
  assert.deepEqual(await replaceWindowsFile(host, context, { ...input, bytes: Buffer.from("duplicate") }),
    { status: "uncertain" });
  assert.equal(readFileSync(target, "utf8"), "after");

  const lostReply = {
    invoke(operation, args) {
      assert.equal(host.invoke(operation, args), "published");
      throw Error("reply lost");
    },
  };
  const lost = { ...context, publicationId: randomBytes(32).toString("hex") };
  assert.deepEqual(await replaceWindowsFile(lostReply, lost, { ...input, bytes: Buffer.from("again") }),
    { status: "uncertain" });
  assert.equal(readFileSync(target, "utf8"), "again");
  host.close();
  assert.equal(await reconcileInFreshWorker(binding, lost.publicationId), "completed");
  assert.equal(await reconcileInFreshWorker(binding, context.publicationId), "uncertain");
  assert.equal(await reconcileInFreshWorker(binding, randomBytes(32).toString("hex")), "uncertain");
  host = createHost(options);
  const deniedRename = { ...context, publicationId: randomBytes(32).toString("hex") };
  const unlock = await holdWithoutDeleteSharing(target);
  try {
    assert.deepEqual(await replaceWindowsFile(host, deniedRename, input), { status: "uncertain" });
  } finally {
    await unlock();
  }
  assert.equal(readFileSync(target, "utf8"), "again");
  host.close();
  assert.equal(await reconcileInFreshWorker(binding, deniedRename.publicationId), "fenced");
  assert.equal(await reconcileInFreshWorker(binding, deniedRename.publicationId), "fenced");
  assert.equal(readFileSync(target, "utf8"), "again");
  host = createHost(options);
  assert.deepEqual(await replaceWindowsFile(host, deniedRename, input), { status: "uncertain" });
  assert.equal(readFileSync(target, "utf8"), "again");
  acl(target, "/inheritance:e");
  await assert.rejects(replaceWindowsFile(host, { ...context, publicationId: randomBytes(32).toString("hex") }, input), { code: "source_unavailable", definitive: true });
  assert.equal(readFileSync(target, "utf8"), "again");
  assert.ok(readdirSync(stage).every((name) => /^(?:evidence|fenced)-[a-f0-9]{64}$/.test(name)));
  console.log("Windows NTFS publication fixture passed");
} finally {
  host?.close();
  rmSync(scratch, { recursive: true, force: true });
}
