import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { realpath, readFile, stat } from "node:fs/promises";
import { createRequire } from "node:module";
import { join, relative, isAbsolute, sep } from "node:path";

const protocolVersion = 1;
const requireAddon = createRequire(import.meta.url);

type Target = {
  platform: string;
  arch: string;
  runtime: string;
  napiVersion: number;
  module: string;
  sha256: string;
};

export interface NativeFolderHost {
  invoke(operation: string, input: unknown): unknown | Promise<unknown>;
  close(): void | Promise<void>;
}

function runtimeTarget() {
  const { platform, arch, versions } = process;
  const napiVersion = Number(versions.napi);
  if (!versions.node.startsWith("24.") || !Number.isSafeInteger(napiVersion) || !["x64", "arm64"].includes(arch)) {
    throw Error("Native folder runtime unavailable");
  }
  if (platform === "linux") {
    const report = process.report?.getReport() as { header?: { glibcVersionRuntime?: string } } | undefined;
    if (report?.header?.glibcVersionRuntime) return { platform, arch, runtime: "linux-glibc", napiVersion };
  } else if (platform === "darwin" || platform === "win32") {
    return { platform, arch, runtime: platform, napiVersion };
  }
  throw Error("Native folder runtime unavailable");
}

export async function resolveNativeFolderModule(pluginDir: string) {
  const nativeRoot = await realpath(join(pluginDir, "native"));
  if (nativeRoot !== join(await realpath(pluginDir), "native")) throw Error("Native folder package unavailable");
  const manifestPath = join(nativeRoot, "manifest.json");
  if (await realpath(manifestPath) !== manifestPath || (await stat(manifestPath)).size > 64 * 1024) {
    throw Error("Native folder package unavailable");
  }
  const manifest = JSON.parse(await readFile(manifestPath, "utf8")) as { protocolVersion?: unknown; targets?: Target[] };
  if (manifest.protocolVersion !== protocolVersion || !Array.isArray(manifest.targets) || manifest.targets.length > 6) {
    throw Error("Native folder protocol unavailable");
  }
  const active = runtimeTarget();
  const matches = manifest.targets.filter(target => target?.platform === active.platform &&
    target.arch === active.arch && target.runtime === active.runtime);
  const target = matches[0];
  if (matches.length !== 1 || !Number.isSafeInteger(target.napiVersion) || target.napiVersion <= 0 ||
      target.napiVersion > active.napiVersion || typeof target.module !== "string" ||
      !/^modules\/[a-zA-Z0-9_-]+\.node$/.test(target.module) ||
      typeof target.sha256 !== "string" || !/^[a-f0-9]{64}$/.test(target.sha256)) {
    throw Error("Native folder target unavailable");
  }
  const modulePath = join(nativeRoot, target.module);
  const canonical = await realpath(modulePath);
  const within = relative(nativeRoot, canonical);
  if (canonical !== modulePath || isAbsolute(within) || within.startsWith('..' + sep) || !(await stat(canonical)).isFile()) {
    throw Error("Native folder package unavailable");
  }
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(canonical)) hash.update(chunk);
  if (hash.digest("hex") !== target.sha256) throw Error("Native folder package digest mismatch");
  return canonical;
}

/** Call inside the provider's native worker, never from an HTTP request handler. */
export async function loadNativeFolderHost(pluginDir: string, options: unknown): Promise<NativeFolderHost> {
  const modulePath = await resolveNativeFolderModule(pluginDir);
  const addon = requireAddon(modulePath);
  if (addon?.protocolVersion !== protocolVersion || typeof addon.createHost !== "function") {
    throw Error("Native folder protocol unavailable");
  }
  const host = addon.createHost(options);
  if (typeof host?.invoke !== "function" || typeof host.close !== "function") {
    throw Error("Native folder host unavailable");
  }
  return host;
}
