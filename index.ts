import { spawn } from "node:child_process";
import { createHash, timingSafeEqual } from "node:crypto";
import { lstat, readFile, realpath } from "node:fs/promises";
import { createInterface } from "node:readline";
import { isAbsolute, join } from "node:path";
import type { Connection, ContractDefinition, FilesystemContext, FilesystemRoot, PluginContext, PluginInstance } from "../core/server/plugins/api.ts";
import spec from "./filesystem-v1.json" with { type: "json" };

type Root = { rootId: string; name: string; path: string; mode: "read-only" | "read-write"; identity: string[]; stage?: string[] };
type Profile = { id: string; generation: string; keyHash: string; roots: Record<string, Root["mode"]> };
const all = Object.keys(spec.operations);
const reads = all.filter(name => /\.(list|get)$/.test(name) && name !== "filesystem.uploads.get");
const reject = (code: string) => Object.assign(new Error(code), { code, definitive: true });

export default async function setup(ctx: PluginContext): Promise<PluginInstance> {
  const file = join(ctx.dataDir, "folders.json");
  const config: { roots: Root[]; profiles: Profile[] } = await readFile(file, "utf8")
    .then(JSON.parse, (error) => { if (error.code === "ENOENT") return { roots: [], profiles: [] }; throw error; });
  const roots = new Map(config.roots.map(root => [root.rootId, root]));
  const profiles = new Map(config.profiles.map(profile => [profile.id, profile]));
  if (roots.size > 64 || profiles.size > 64 || roots.size !== config.roots.length || profiles.size !== config.profiles.length)
    throw Error("Invalid local folders configuration");
  if (config.profiles.some(profile => !/^[a-f0-9]{64}$/.test(profile.keyHash) ||
    !profile.id || !profile.generation || Object.keys(profile.roots).some(id => {
      const root = roots.get(id), mode = profile.roots[id];
      return !root || !["read-only", "read-write"].includes(mode) || (mode === "read-write" && root.mode !== mode);
    }))) throw Error("Invalid local folders connection profile");

  const windows = process.platform === "win32";
  const publication = !windows || ctx.settings.windowsPublication === true;
  if (publication && config.roots.some(root => root.mode === "read-write" && !root.stage))
    throw Error("Enroll writable folders with private staging enabled");
  const supported = !publication ? all.filter(name => !name.startsWith("filesystem.uploads.") &&
    !["filesystem.files.create", "filesystem.files.replace"].includes(name)) : all;
  const python = ctx.settings.pythonPath || (windows ? "" : "/usr/bin/python3");
  if (roots.size && (typeof python !== "string" || !isAbsolute(python)))
    throw Error("Set the absolute Python executable path in plugin settings");
  const unavailable = new Set<string>();
  let closed = false;
  const helper = roots.size ? spawn(python, ["-I", join(ctx.dir, windows ? "windows_helper.py" : "helper.py"), "serve"], {
    stdio: ["pipe", "pipe", "ignore"],
  }) : undefined;
  const exited = new Promise<void>(resolve => {
    if (helper) helper.once("close", () => resolve());
    else resolve();
  });
  let reply: ((result: any) => void) | undefined;
  const close = () => { closed = true; reply?.(undefined); };
  helper?.on("error", close);
  helper?.on("exit", close);
  helper?.stdin.on("error", close);
  if (helper) createInterface({ input: helper.stdout }).on("line", (line) => {
    try { reply?.(JSON.parse(line)); }
    catch { close(); }
  });

  // One bounded queue orders native effects across every connection and root.
  let pending = Promise.resolve();
  let queued = 0;
  function serial<T>(work: () => Promise<T>): Promise<T> {
    if (queued >= 32) throw reject("rate_limited");
    queued++;
    const task = pending.then(work).finally(() => { queued--; });
    pending = task.then(() => {}, () => {});
    return task;
  }
  async function exchange(command: unknown) {
    if (!helper || closed) throw reject("source_unavailable");
    const result = await new Promise<any>(resolve => {
      reply = resolve;
      helper.stdin.write(JSON.stringify(command) + "\n");
    });
    reply = undefined;
    if (!result) throw Error("Native operation outcome unavailable");
    if (result.error) {
      if (!result.error.definitive) throw Error("Native operation outcome unavailable");
      throw Object.assign(reject(result.error.code), result.error);
    }
    return result.value;
  }
  let pipePending = Promise.resolve();
  let pipeWaiting = 0;
  function send(command: unknown) {
    if (pipeWaiting >= 64) throw reject("rate_limited");
    pipeWaiting++;
    const task = pipePending.then(() => exchange(command)).finally(() => { pipeWaiting--; });
    pipePending = task.then(() => {}, () => {});
    return task;
  }
  if (helper) {
    try { await send({ name: "initialize", roots: config.roots }); }
    catch (error) {
      helper.stdin.end();
      await exited;
      throw error;
    }
  }

  function binding(connection: Connection) {
    const profile = profiles.get(connection.credentials?.profile);
    if (!profile || profile.generation !== connection.credentials?.generation || closed)
      throw reject("permission_denied");
    return profile;
  }
  function access(operation: string, args: Record<string, unknown>, connection: Connection) {
    const profile = binding(connection);
    if (!supported.includes(operation)) throw reject("operation_not_supported");
    if (operation === "filesystem.roots.list") return { profile };
    const id = String(args.rootId), root = roots.get(id);
    const mode = Object.hasOwn(profile.roots, id) ? profile.roots[id] : undefined;
    if (!root || !mode) throw reject("not_found");
    if (mode === "read-only" && !reads.includes(operation)) throw reject("read_only");
    for (const field of ["path", "source", "destination"]) {
      const path = args[field] as string[] | undefined;
      if (path?.some(segment => {
        const name = segment.toLowerCase();
        return name === ".switchboard-staging" || (windows && name.startsWith(".switchboard-permissions-"));
      }))
        throw reject("invalid_path");
    }
    return { profile, root };
  }
  function describe(profile: Profile): FilesystemRoot[] {
    return Object.entries(profile.roots).map(([id, mode]) => {
      const writable = mode === "read-write", root = roots.get(id)!;
      return {
        rootId: id, name: root.name, mode, operations: writable ? supported : reads,
        capabilities: {
          nameComparison: "provider", directories: "real", persistentEmptyDirectories: true,
          emptyOnlyDelete: writable, renameKinds: writable ? ["file", "directory"] : [],
          atomicRename: writable, atomicReplace: writable && publication, versionPinnedReads: false,
          uploadDispositions: writable && publication ? ["create", "replace"] : [],
          resumeLifetimeMs: 1800000, restartSurvival: false,
        },
        limits: { inlineBytes: 524288, chunkBytes: 524288, maxObjectBytes: "8589934592" },
      };
    });
  }
  const contracts: ContractDefinition = {
    version: 1,
    available(connection) {
      try {
        const modes = Object.values(binding(connection).roots);
        return modes.includes("read-write") ? supported : modes.length ? reads : [];
      } catch { return []; }
    },
    operations: Object.fromEntries(Object.entries(spec.operations).map(([operation, schemas]) => [operation, {
      category: "filesystem", readOnly: reads.includes(operation) || operation === "filesystem.uploads.get",
      inputSchema: { ...schemas.input, definitions: spec.definitions },
      outputSchema: { ...schemas.output, definitions: spec.definitions },
      async authorize(args, context) {
        const { root } = access(operation, args, context.connection);
        if (!root) return;
        if (windows) {
          await send({ name: "inspect-root", args: {}, scope: context.callerScope, generation: "", root: root.rootId });
          return;
        }
        if (unavailable.has(root.rootId)) throw reject("source_unavailable");
        try {
          const info = await lstat(root.path, { bigint: true });
          if (info.isDirectory() && String(info.dev) === root.identity[0] &&
            String(info.ino) === root.identity[1] &&
            (root.identity.length === 2 || String(info.birthtimeNs) === root.identity[2]) &&
            await realpath(root.path) === root.path) return;
        } catch { /* Treat a missing or inaccessible enrolled location as unavailable. */ }
        unavailable.add(root.rootId);
        throw reject("source_unavailable");
      },
      invoke(args, context) {
        const live = context as FilesystemContext;
        return serial(async () => {
          await live.checkAccess();
          live.signal.throwIfAborted();
          const { profile, root } = access(operation, args, live.connection);
          if (!root) return { items: describe(profile), coverage: { complete: true } };
          const command = { name: operation.slice("filesystem.".length), args, scope: live.callerScope, generation: profile.generation, root: root.rootId };
          if (command.name === "uploads.commit") {
            await send({ ...command, name: "uploads.prepare" });
            await live.checkAccess();
            live.signal.throwIfAborted();
          }
          return send(command);
        });
      },
    }])),
  };
  return {
    services: [{
      id: "filesystem-local", name: "Local folders", contracts,
      authMethods: [{
        id: "enrolled", name: "Folder profile", unavailable: profiles.size ? undefined : "No folder profiles are enrolled",
        fields: [{ key: "key", label: "Enrollment key", type: "secret", required: true }],
        connect({ config, connection }) {
          if (typeof config.key !== "string" || config.key.length > 128) throw Error("Invalid enrollment key");
          const digest = createHash("sha256").update(config.key).digest();
          const profile = [...profiles.values()].find(item => timingSafeEqual(digest, Buffer.from(item.keyHash, "hex")));
          if (!profile) throw Error("Invalid enrollment key");
          if (connection && (connection.credentials?.profile !== profile.id || connection.credentials?.generation !== profile.generation))
            throw Error("Create a new connection for this folder profile");
          return { credentials: { profile: profile.id, generation: profile.generation }, config: {} };
        },
        authorize() { throw Error("Use the filesystem contract"); },
      }],
    }],
    async dispose() {
      close();
      helper?.stdin.end();
      await exited;
    },
  };
}
