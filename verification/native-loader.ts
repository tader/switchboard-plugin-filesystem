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
