import { after, test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import net from "node:net";
import { spawn, type ChildProcess } from "node:child_process";
import type { AddressInfo } from "node:net";
import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
const core = path.resolve(process.argv[2] ?? "../core");
const plugin = path.resolve(import.meta.dirname, "..");
const windows = process.platform === "win32";
const python = process.env.FILESYSTEM_TEST_PYTHON ?? "/usr/bin/python3";
const editor = process.env.FILESYSTEM_TEST_VIM ?? "vim";
const helper = windows ? "windows_helper.py" : "helper.py";
if (windows && !process.env.FILESYSTEM_TEST_PYTHON) throw Error("Set FILESYSTEM_TEST_PYTHON to the absolute Windows Python path");
const { filesystemConformance } = await import(path.join(core, "test/conformance/filesystem.ts"));
const digest = (data: Buffer) => createHash("sha256").update(data).digest("hex");
const key = randomBytes(32).toString("base64url");
const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "filesystem-peers-")), children: ChildProcess[] = [];
after(async () => {
  await Promise.all(children.map(child => new Promise<void>(resolve => { if (child.exitCode !== null) return resolve(); child.once("exit", () => resolve()); child.kill(); })));
  fs.rmSync(scratch, { recursive: true, force: true });
});
async function until(fn: () => any | Promise<any>, description = "condition") {
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    if (await fn()) return;
    await new Promise((r) => setTimeout(r, 40));
  }
  throw Error("Timed out: " + description);
}
async function freePort() {
  const server = net.createServer();
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as AddressInfo).port;
  await new Promise<void>((r) => server.close(() => r()));
  return port;
}
async function launch(name: string) {
  const dir = path.join(scratch, name);
  fs.mkdirSync(path.join(dir, "plugins"), { recursive: true });
  const pluginDir = path.join(dir, "plugins/filesystem-local");
  const exports = path.join(dir, "exports");
  fs.mkdirSync(exports);
  if (name === "origin") {
    fs.mkdirSync(pluginDir);
    fs.copyFileSync(path.join(plugin, "verification/legacy-manifest.json"), path.join(pluginDir, "plugin.json"));
    for (const file of ["package.json", "index.ts", "filesystem-v1.json", helper])
      fs.copyFileSync(path.join(plugin, file), path.join(pluginDir, file));
    const roots = ["rw", "ro"].map(id => {
      const root = path.join(exports, id);
      fs.mkdirSync(root);
      fs.writeFileSync(path.join(root, "seed.txt"), "abcdef");
      return JSON.parse(execFileSync(python, ["-I", path.join(plugin, helper), "enroll", root, id, id === "rw" ? "read-write" : "read-only"], { encoding: "utf8" }));
    });
    const data = path.join(dir, "plugin-data/filesystem-local");
    fs.mkdirSync(data, { recursive: true });
    fs.writeFileSync(path.join(data, "folders.json"), JSON.stringify({ roots, profiles: [{ id: "fixture", generation: "fixture-v1", keyHash: digest(Buffer.from(key)), roots: { rw: "read-write", ro: "read-only" } }] }), { mode: 0o600 });
  }
  const port = await freePort(),
    url = "http://127.0.0.1:" + port;
  let output = "",
    cookie = "";
  const child = spawn(
    process.execPath,
    ["--disable-warning=ExperimentalWarning", "server/main.ts"],
    {
      cwd: core,
      env: {
        ...process.env,
        SWITCHBOARD_DATA_DIR: dir,
        SWITCHBOARD_PORT: String(port),
        SWITCHBOARD_HOST: "127.0.0.1",
        SWITCHBOARD_PUBLIC_URL: url,
        SWITCHBOARD_WATCH_PLUGINS: "false",
        SWITCHBOARD_SHARED_CONTRACTS: "1",
      },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  children.push(child);
  child.stdout!.on("data", (b) => (output += b));
  child.stderr!.on("data", (b) => (output += b));
  await until(() => output.includes("Switchboard listening"), "launch " + name);
  const request = async (
    method: string,
    route: string,
    body?: unknown,
    token?: string,
  ) => {
    const response = await fetch(url + route, {
      method,
      headers: {
        "content-type": "application/json",
        "connection": "close",
        "sec-fetch-site": "same-origin",
        ...(token ? { authorization: "Bearer " + token } : { cookie }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    if (response.headers.get("set-cookie"))
      cookie = response.headers.get("set-cookie")!.split(";")[0];
    return { status: response.status, data: (await response.json()) as any };
  };
  const invite = output.match(/\/invite#(\S+)/)?.[1];
  assert.ok(invite, output);
  assert.equal(
    (
      await request("POST", "/api/auth/invite", {
        token: invite,
        password: "fixture-password",
      })
    ).status,
    200,
  );
  if (name === "origin" && (windows || process.env.FILESYSTEM_TEST_PYTHON)) {
    const settings = await request("PUT", "/api/admin/plugins/filesystem-local/settings", { pythonPath: python, windowsPublication: windows });
    assert.equal(settings.status, 200, JSON.stringify(settings.data));
  }
  const user = (await request("GET", "/api/me")).data;
  return {
    dir,
    url,
    request,
    user,
    child,
    get cookie() {
      return cookie;
    },
    get output() {
      return output;
    },
  };
}
async function pair(receiver: any, sender: any) {
  const incoming = await receiver.request("POST", "/api/admin/peers", {
    name: "From " + sender.user.id,
    ownerUserId: receiver.user.id,
  });
  assert.equal(incoming.status, 201);
  const outgoing = await sender.request("POST", "/api/admin/peers", {
    direction: "outgoing",
    name: "To " + receiver.user.id,
    url: receiver.url,
    token: incoming.data.token,
    ownerUserId: sender.user.id,
  });
  assert.equal(outgoing.status, 201);
  await until(async () =>
    (await receiver.request("GET", "/api/admin/peers")).data.some(
      (p: any) => p.id === incoming.data.peer.id && p.online,
    ),
  );
  return { incoming: incoming.data.peer.id, outgoing: outgoing.data.peer.id };
}
test("local folders through direct and peer calls", { timeout: 3600000 }, async () => {
  const origin = await launch("origin"), gateway = await launch("gateway");
  const peer = await pair(gateway, origin);
  const connected = await origin.request("POST", "/api/connections", { service: "filesystem-local", method: "enrolled", name: "storage", config: { key } });
  assert.equal(connected.status, 200, JSON.stringify(connected.data) + origin.output);
  const originId = connected.data.connection.id;
  const share = (peerIds: string[]) => origin.request("PUT", `/api/connections/${originId}/shares`, { peerIds });
  assert.equal((await share([peer.outgoing])).status, 200);
  let remote: any;
  await until(async () => { remote = (await gateway.request("GET", "/api/connections")).data.find((c: any) => c.name === "storage"); return remote; });
  async function driver(node: typeof origin, id: string) {
    const issued = await node.request("POST", "/api/tokens", { name: "storage-client", connectionIds: [id] });
    assert.equal(issued.status, 201);
    const token = issued.data.secret, base = `/api/connections/${id}/contracts/v1`;
    return {
      describe: () => node.request("GET", base, undefined, token),
      call: (operation: string, args: Record<string, unknown>, idempotencyKey?: string) =>
        node.request("POST", base + "/call", { operation, arguments: args, ...(idempotencyKey ? { idempotencyKey } : {}) }, token),
    };
  }
  const direct = await driver(origin, originId);
  const client = await driver(gateway, remote.id);
  await filesystemConformance(direct, "direct");
  await filesystemConformance(client, "peer");
  const root = path.join(origin.dir, "exports/rw"), outside = path.join(origin.dir, "outside.txt");
  fs.writeFileSync(outside, "outside fixture");
  fs.symlinkSync(outside, path.join(root, "redirect"));
  fs.symlinkSync(origin.dir, path.join(root, "redirect-dir"), windows ? "junction" : "dir");
  fs.linkSync(outside, path.join(root, "alias"));
  const before = fs.statSync(outside);
  assert.equal((await client.call("filesystem.entries.get", { rootId: "rw", path: [".."] })).status, 400);
  const contenders = {
    rootId: "rw", path: ["race.txt"], data: Buffer.from("safe fixture").toString("base64"),
  };
  const racing = await Promise.all([
    direct.call("filesystem.files.create", contenders, "direct-race"),
    client.call("filesystem.files.create", contenders, "peer-race"),
  ]);
  assert.deepEqual(racing.map(result => result.status).sort(), [200, 409]);
  assert.equal(fs.readFileSync(path.join(root, "race.txt"), "utf8"), "safe fixture");
  const listed = await client.call("filesystem.entries.list", { rootId: "rw", path: [] });
  assert.equal(listed.status, 200);
  assert.equal(listed.data.coverage.complete, false);
  assert.equal(listed.data.items.some((item: any) => [".switchboard-staging", "redirect", "alias"].includes(item.name)), false);
  for (const segments of [["redirect"], ["redirect-dir", "outside.txt"], ["alias"], [".switchboard-staging"]]) {
    const location = { rootId: "rw", path: segments };
    assert.equal((await client.call("filesystem.content.get", location)).status, 400);
    assert.equal((await direct.call("filesystem.files.replace", { ...location, data: "" }, "replace-" + segments[0])).status, 400);
    assert.equal((await direct.call("filesystem.entries.rename", { rootId: "rw", source: ["seed.txt"], destination: segments }, "rename-" + segments[0])).status, 400);
    assert.equal((await client.call("filesystem.entries.rename", { rootId: "rw", source: segments, destination: ["escaped"] }, "rename-src-" + segments[0])).status, 400);
  }
  const target = { rootId: "rw", path: ["edit.md"] }, upload = { rootId: "rw", transferId: "edit-upload" };
  const b64 = (s: string) => Buffer.from(s).toString("base64");
  const call = (name: string, args: Record<string, unknown>, key?: string) => client.call("filesystem." + name, args, key);
  assert.equal((await call("files.create", { ...target, data: b64("initial") }, "edit-create")).status, 200);
  assert.equal((await call("uploads.begin", { ...target, ...upload, disposition: "replace", size: "0", sha256: digest(Buffer.alloc(0)) }, "edit-begin")).status, 200);
  const editPath = path.join(root, "edit.md");
  const old = fs.statSync(editPath);
  execFileSync(editor, ["-Nu", "NONE", "-i", "NONE", "-n", "-es", "-c", "set backupcopy=no backup writebackup backupskip=", "-c", "%s/initial/local-editor/", "-c", "wq", editPath]);
  assert.notEqual(fs.statSync(editPath).ino, old.ino);
  assert.match(fs.readFileSync(editPath, "utf8"), /local-editor/);
  assert.equal((await call("uploads.commit", upload, "edit-commit")).status, 200);
  assert.equal(fs.statSync(editPath).size, 0);
  for (const disposition of ["create", "replace"]) {
    const upload = { rootId: "rw", transferId: "redirect-" + disposition };
    const leaf = "conditional-" + disposition;
    assert.equal((await call("uploads.begin", { ...upload, path: [leaf], disposition, size: "0", sha256: digest(Buffer.alloc(0)) }, "begin-" + leaf)).status, 200);
    fs.symlinkSync(outside, path.join(root, leaf));
    assert.equal((await call("uploads.commit", upload, "commit-" + leaf)).status, 400);
    assert.equal((await call("uploads.abort", upload, "abort-" + leaf)).status, 200);
  }
  assert.equal(fs.readFileSync(outside, "utf8"), "outside fixture");
  const after = fs.statSync(outside);
  assert.deepEqual([after.ino, after.mode, after.mtimeMs, after.ctimeMs, after.nlink], [before.ino, before.mode, before.mtimeMs, before.ctimeMs, before.nlink]);
  console.log("Direct and peer conformance, native endpoint rejection, and Vim replacement-save passed");

  if (process.env.FILESYSTEM_LARGE_TRANSFER === "1") {
    assert.equal(process.platform, "linux", "The 5 GiB harness uses Linux sha256sum and procfs");
    const length = 5 * 1024 ** 3, chunkSize = 524288;
    // Independent source file on disk. Hash it and the final destination with sha256sum.
    const source = path.join(origin.dir, "source.bin");
    const pattern = randomBytes(chunkSize);
    const fd = fs.openSync(source, "w+");
    try {
      for (let offset = 0; offset < length; offset += chunkSize) fs.writeSync(fd, pattern, 0, pattern.length, offset);
      const sha = (file: string) => execFileSync("sha256sum", [file], { encoding: "utf8" }).split(" ")[0];
      const hash = sha(source);
      const upload = { rootId: "rw", transferId: "large-fixture" };
      const leaf = { rootId: "rw", path: ["large.bin"] };
      const begin = await call("uploads.begin", { ...leaf, ...upload, disposition: "create", size: String(length), sha256: hash }, "large-begin");
      assert.equal(begin.status, 200, JSON.stringify(begin.data));
      const unauthorized = await driver(gateway, remote.id);
      assert.equal((await unauthorized.call("filesystem.uploads.chunk", { ...upload, offset: "0", data: "", sha256: digest(Buffer.alloc(0)) })).status, 404);
      const request = { ...upload, data: pattern.toString("base64"), sha256: digest(pattern) };
      let offset = 0;
      const window = process.env.FILESYSTEM_TRANSFER_WINDOW === "1" ? 1 : 4;
      const writeChunk = (offset: number) => call("uploads.chunk", { ...request, offset: String(offset) });
      const resumeAt = 128 * chunkSize;
      while (offset < length) {
        if (offset === resumeAt) {
          // Consume and discard the acknowledgement, then disconnect before the next request.
          await writeChunk(offset);
          assert.equal((await call("entries.get", leaf)).status, 404);
          assert.equal((await gateway.request("PATCH", `/api/admin/peers/${peer.incoming}`, { disabled: true })).status, 200);
          await until(async () => (await gateway.request("GET", "/api/admin/peers")).data.some((p: any) => p.id === peer.incoming && !p.online));
          assert.equal((await gateway.request("PATCH", `/api/admin/peers/${peer.incoming}`, { disabled: false })).status, 200);
          await until(async () => (await gateway.request("GET", "/api/admin/peers")).data.some((p: any) => p.id === peer.incoming && p.online));
          const status = await call("uploads.get", upload);
          assert.equal(status.status, 200, JSON.stringify(status.data));
          assert.equal(status.data.nextOffset, String(offset + chunkSize));
          console.log("Peer reconnected at offset", status.data.nextOffset);
          const duplicate = await writeChunk(offset);
          assert.equal(duplicate.status, 200, JSON.stringify(duplicate.data));
          offset += chunkSize;
        }
        const nextGiB = (Math.floor(offset / 1073741824) + 1) * 1073741824;
        const stop = Math.min(offset + window * chunkSize, nextGiB, offset < resumeAt ? resumeAt : length);
        const offsets = Array.from({ length: (stop - offset) / chunkSize }, (_, index) => offset + index * chunkSize);
        const results = await Promise.all(offsets.map(writeChunk));
        for (const [index, result] of results.entries()) {
          if (result.status === 200) {
            assert.equal(result.data.nextOffset, String(offsets[index] + chunkSize));
          } else {
            assert.equal(result.status, 409, JSON.stringify(result.data));
            assert.equal(result.data.error.code, "offset_conflict");
            const retry = await writeChunk(offsets[index]);
            assert.equal(retry.status, 200, JSON.stringify(retry.data));
            assert.equal(retry.data.nextOffset, String(offsets[index] + chunkSize));
          }
        }
        offset = stop;
        if (offset % 1073741824 === 0 && process.platform === "linux") {
          const rss = (pid: number) => fs.readFileSync(`/proc/${pid}/status`, "utf8").match(/VmHWM:\s+(\d+)/)?.[1];
          const originPid = origin.child.pid!, gatewayPid = gateway.child.pid!;
          const helperPid = Number(fs.readFileSync(`/proc/${originPid}/task/${originPid}/children`, "utf8").trim());
          console.log("Peer staged bytes", offset, "peak RSS KiB (origin, gateway, helper)", rss(originPid), rss(gatewayPid), rss(helperPid));
        }
      }
      assert.equal((await call("uploads.commit", upload, "large-commit")).status, 200);
      const destination = path.join(root, "large.bin"), destinationHash = sha(destination);
      assert.equal(fs.statSync(destination).size, length);
      assert.equal(destinationHash, hash);
      console.log("Verified", length, "bytes; source and destination SHA-256", hash);
      fs.writeFileSync(destination, "later edit");
      assert.equal((await call("uploads.commit", upload, "large-commit")).status, 200);
      assert.equal(fs.readFileSync(destination, "utf8"), "later edit");
    } finally { fs.closeSync(fd); }
  }
  assert.equal((await share([])).status, 200);
  assert.ok([403, 404, 499].includes((await call("uploads.commit", upload, "edit-commit")).status));
  const boundId = windows ? "ro" : "rw";
  const boundRoot = path.join(origin.dir, "exports", boundId);
  fs.renameSync(boundRoot, boundRoot + "-moved");
  fs.mkdirSync(boundRoot);
  assert.equal((await direct.call("filesystem.entries.get", { rootId: boundId, path: [] })).status, 503);
  fs.renameSync(boundRoot, boundRoot + "-replacement");
  fs.renameSync(boundRoot + "-moved", boundRoot);
  assert.equal((await direct.call("filesystem.entries.get", { rootId: boundId, path: [] })).status, 503);
});
