import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { execFileSync } from "node:child_process";
import { linkSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { replaceWindowsFile } from "./publication.ts";

const { createHost } = createRequire(import.meta.url)(resolve(process.argv[2]));
const scratch = mkdtempSync(join(tmpdir(), "windows-publication-"));
const stage = join(scratch, ".switchboard-staging");
const target = join(scratch, "target.txt");
let host;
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
  host = createHost({ roots: [scratch], privatePaths: [] });
  const draft = "publication-fixture";
  const initial = host.invoke("folders.open", { draft });
  const [root] = host.invoke("folders.browse", { draft, location: initial.location }).children;
  const { selection } = host.invoke("folders.browse", { draft, location: root.location });
  const { binding, pin } = host.invoke("folders.prepare", { draft, selection, allowWrite: false });
  host.invoke("folders.release", { draft, pin });
  host.invoke("folders.closeDraft", { draft });

  const scope = { rootId: "root", revision: "saved" };
  const input = { ...scope, binding, name: "target.txt", bytes: Buffer.from("after") };
  const context = {
    connection: { managedFolder: { ...scope, allowWrite: true } },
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
  await assert.rejects(replaceWindowsFile(host, context, { ...input, binding: stale }),
    { code: "source_unavailable", definitive: true });
  const alias = join(scratch, "alias.txt");
  linkSync(target, alias);
  await assert.rejects(replaceWindowsFile(host, context, input), { code: "source_unavailable", definitive: true });
  assert.equal(readFileSync(alias, "utf8"), "before");
  unlinkSync(alias);
  acl(stage, "/inheritance:e");
  await assert.rejects(replaceWindowsFile(host, context, input), { code: "source_unavailable", definitive: true });
  assert.equal(readFileSync(target, "utf8"), "before");
  acl(stage, "/inheritance:r", "/grant:r", `*${sid}:(OI)(CI)F`);

  assert.deepEqual(await replaceWindowsFile(host, context, input), { status: "accepted" });
  assert.equal(readFileSync(target, "utf8"), "after");
  assert.equal(acl(target), originalAcl);
  assert.deepEqual(readdirSync(stage), []);

  const lostReply = {
    invoke(operation, args) {
      assert.equal(host.invoke(operation, args), "published");
      throw Error("reply lost");
    },
  };
  assert.deepEqual(await replaceWindowsFile(lostReply, context, { ...input, bytes: Buffer.from("again") }),
    { status: "uncertain" });
  assert.equal(readFileSync(target, "utf8"), "again");
  acl(target, "/inheritance:e");
  await assert.rejects(replaceWindowsFile(host, context, input), { code: "source_unavailable", definitive: true });
  assert.equal(readFileSync(target, "utf8"), "again");
  assert.deepEqual(readdirSync(stage), []);
  console.log("Windows NTFS publication fixture passed");
} finally {
  host?.close();
  rmSync(scratch, { recursive: true, force: true });
}
