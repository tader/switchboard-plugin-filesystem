import { constants, type BigIntStats } from 'node:fs';
import { lstat, open, realpath } from 'node:fs/promises';
import { basename, isAbsolute, join, relative, sep } from 'node:path';
import { createHash } from 'node:crypto';
import type { Connection, FilesystemEntry } from './types/api.d.ts';

export const CHUNK_BYTES = 512 * 1024;
export const MAX_BYTES = 8 * 1024 ** 3;
export const PRIVATE_PREFIX = '.switchboard-upload-';
export const fail = (code: string, extra = {}) => Object.assign(new Error(code), { code, definitive: true, ...extra });
export type Root = { path: string; rootId: string; identity: string; write: boolean };
export const identity = (s: BigIntStats) => `${s.dev}:${s.ino}:${s.birthtimeNs}`;
export const version = (s: BigIntStats) => createHash('sha256').update(`${identity(s)}:${s.size}:${s.mtimeNs}:${s.ctimeNs}`).digest('hex');
export function validName(name: string) {
  return name.length > 0 && name.length <= 255 && !['.', '..'].includes(name) &&
    !/[/\\\u0000-\u001f:]/u.test(name) && !name.toLowerCase().startsWith(PRIVATE_PREFIX) &&
    !/[\ud800-\udfff]/u.test(name) && (process.platform !== 'win32' ||
      (!/[<>"|?*]|[. ]$/u.test(name) && !/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/iu.test(name)));
}
export function segments(value: unknown): string[] {
  if (!Array.isArray(value) || value.length > 128 || value.some(n => typeof n !== 'string' || !validName(n))) throw fail('invalid_path');
  return value;
}
export async function enroll(folder: unknown, write: unknown): Promise<Root> {
  if (typeof folder !== 'string' || !isAbsolute(folder) || folder.includes('\0')) throw fail('invalid_path');
  const path = await realpath(folder);
  if (path.split(sep).some(part => part.toLowerCase().startsWith(PRIVATE_PREFIX))) throw fail('invalid_path');
  const s = await lstat(path, { bigint: true });
  if (!s.isDirectory() || s.isSymbolicLink()) throw fail('invalid_path');
  return { path, identity: identity(s), rootId: crypto.randomUUID(), write: write === true };
}
export function rootFor(connection: Connection): Root {
  const root = connection.credentials?.root as Root;
  if (!root || typeof root.path !== 'string' || !isAbsolute(root.path) || !root.rootId || !root.identity) throw fail('permission_denied');
  return root;
}
export async function inspectRoot(root: Root) {
  const s = await lstat(root.path, { bigint: true });
  if (!s.isDirectory() || s.isSymbolicLink() || identity(s) !== root.identity || await realpath(root.path) !== root.path)
    throw fail('source_unavailable');
}
export function checkEntry(s: BigIntStats) {
  if (s.isSymbolicLink() || (!s.isFile() && !s.isDirectory()) || (s.isFile() && s.nlink !== 1n)) throw fail('operation_not_supported');
}
/** Check every component, including junctions. Host administrators remain trusted. */
export async function resolveEntry(root: Root, value: unknown, missingLeaf = false) {
  const parts = segments(value);
  await inspectRoot(root);
  let path = root.path;
  for (let i = 0; i < parts.length; i++) {
    path = join(path, parts[i]);
    try {
      const s = await lstat(path, { bigint: true });
      checkEntry(s);
      if (i < parts.length - 1 && !s.isDirectory()) throw fail('not_found');
      // A junction is a symlink on Node; the canonical check also catches redirects.
      if (await realpath(path) !== path) throw fail('operation_not_supported');
    } catch (error: any) {
      if (!(missingLeaf && i === parts.length - 1 && error.code === 'ENOENT')) throw error;
    }
  }
  const rel = relative(root.path, path);
  if (rel === '..' || rel.startsWith('..' + sep) || isAbsolute(rel)) throw fail('invalid_path');
  return path;
}
export async function openRegular(path: string, write = false) {
  const before = await lstat(path, { bigint: true });
  checkEntry(before);
  if (!before.isFile()) throw fail('conflict');
  const handle = await open(path, (write ? constants.O_RDWR : constants.O_RDONLY) | (process.platform === 'win32' ? 0 : constants.O_NOFOLLOW));
  try {
    const after = await handle.stat({ bigint: true });
    checkEntry(after);
    if (!after.isFile() || identity(before) !== identity(after)) throw fail('conflict');
    return handle;
  } catch (error) { await handle.close(); throw error; }
}
export function metadata(path: string[], s: BigIntStats, root: Root): FilesystemEntry {
  checkEntry(s);
  return { path, name: path.at(-1) ?? (basename(root.path) || root.path), kind: s.isDirectory() ? 'directory' : 'file',
    modifiedAt: Number.isFinite(s.mtime.getTime()) ? s.mtime.toISOString() : null,
    ...(s.isFile() ? { size: String(s.size) } : {}), version: version(s) };
}
export function bytes(value: unknown) {
  if (typeof value !== 'string' || value.length > 699052) throw fail('invalid_arguments');
  const data = Buffer.from(value, 'base64');
  if (data.length > CHUNK_BYTES || data.toString('base64') !== value) throw fail('invalid_arguments');
  return data;
}
export function number(value: unknown) {
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]{0,19})$/.test(value) || BigInt(value) > BigInt(Number.MAX_SAFE_INTEGER)) throw fail('size_limit');
  return Number(value);
}
export function publicError(error: any) {
  if (error?.definitive) return error;
  const codes: Record<string, string> = { ENOENT: 'not_found', ENOTDIR: 'not_found', EEXIST: 'conflict', ENOTEMPTY: 'directory_not_empty', EISDIR: 'conflict', EACCES: 'permission_denied', EPERM: 'permission_denied', ELOOP: 'operation_not_supported', ENOSPC: 'storage_exhausted', EDQUOT: 'storage_exhausted', EXDEV: 'operation_not_supported' };
  return codes[error?.code] ? fail(codes[error.code]) : new Error('Filesystem operation outcome unavailable');
}
