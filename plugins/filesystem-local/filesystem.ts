import { createHash, randomUUID } from 'node:crypto';
import type { Dir } from 'node:fs';
import { lstat, link, mkdir, open, opendir, rename, rmdir, unlink } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import type { FilesystemContext, FilesystemEntry } from './types/api.d.ts';
import { CHUNK_BYTES, MAX_BYTES, PRIVATE_PREFIX, bytes, fail, identity, inspectRoot, metadata, number, openRegular, resolveEntry, rootFor, segments, validName, version, type Root } from './paths.ts';

const LIFETIME = 30 * 60_000;
type Upload = { owner: string; root: Root; transferId: string; path: string[]; temporary: string; identity: string; disposition: 'create' | 'replace'; size: number; sha256: string; next: number; expires: number; state: 'staging' | 'committed' | 'aborted' };
type Listing = { owner: string; query: string; path: string; directory: Dir; version: string; expires: number; incomplete: boolean };
export type WorkContext = FilesystemContext & { progress?(completed: number, total: number): void };
const receipt = (resourceId?: string) => ({ status: 'accepted', ...(resourceId ? { resourceId } : {}) });
export const scope = (ctx: FilesystemContext) => JSON.stringify([ctx.connection.id, ctx.callerScope]);

export class Filesystem {
  uploads = new Map<string, Upload>();
  listings = new Map<string, Listing>();
  private queues = new Map<string, { tail: Promise<unknown>; count: number }>();
  private timer = setInterval(() => { void this.cleanup(); }, 60_000).unref();
  private async cleanup() {
    for (const [key, listing] of this.listings) if (listing.expires <= Date.now()) {
      this.listings.delete(key); await listing.directory.close().catch(() => {});
    }
    for (const [key, upload] of this.uploads) if (upload.expires <= Date.now()) {
      this.uploads.delete(key); if (upload.state === 'staging') await unlink(upload.temporary).catch(() => {});
    }
  }
  async dispose() {
    clearInterval(this.timer);
    await Promise.all([...this.queues.values()].map(queue => queue.tail.catch(() => {})));
    for (const listing of this.listings.values()) await listing.directory.close().catch(() => {});
    for (const upload of this.uploads.values()) if (upload.state === 'staging') await unlink(upload.temporary).catch(() => {});
    this.listings.clear(); this.uploads.clear();
  }
  async guarded(ctx: WorkContext) {
    ctx.signal.throwIfAborted();
    await ctx.checkAccess({ signal: ctx.signal });
    await inspectRoot(rootFor(ctx.connection));
    ctx.signal.throwIfAborted();
  }
  async run(operation: string, args: any, ctx: WorkContext): Promise<any> {
    if (/\.(get|list)$/.test(operation)) return this.execute(operation, args, ctx);
    const root = rootFor(ctx.connection);
    let queue = this.queues.get(root.path);
    if (!queue) { queue = { tail: Promise.resolve(), count: 0 }; this.queues.set(root.path, queue); }
    if (queue.count >= 64) throw fail('rate_limited');
    queue.count++;
    const task = queue.tail.then(() => this.execute(operation, args, ctx));
    queue.tail = task.catch(() => {});
    try { return await task; }
    finally { if (--queue.count === 0) this.queues.delete(root.path); }
  }
  private async list(a: any, ctx: WorkContext, root: Root) {
    const path = await resolveEntry(root, a.path);
    const info = await lstat(path, { bigint: true });
    if (!info.isDirectory()) throw fail('conflict');
    const query = JSON.stringify([scope(ctx), root.rootId, a.path, a.limit ?? 100]);
    let listing: Listing;
    if (a.cursor) {
      const previous = this.listings.get(a.cursor);
      if (!previous || previous.query !== query || previous.expires <= Date.now() || previous.version !== version(info)) throw fail('stale_cursor');
      this.listings.delete(a.cursor); listing = previous;
    } else {
      if (this.listings.size >= 64) throw fail('rate_limited');
      listing = { owner: scope(ctx), query, path, directory: await opendir(path), version: version(info), expires: Date.now() + LIFETIME, incomplete: false };
    }
    const items: FilesystemEntry[] = [];
    let done = false;
    try {
      for (let scanned = 0; scanned < 1000 && items.length < Math.min(a.limit ?? 100, 100); scanned++) {
        ctx.signal.throwIfAborted();
        const entry = await listing.directory.read();
        if (!entry) { done = true; break; }
        if (entry.name.toLowerCase().startsWith(PRIVATE_PREFIX)) continue;
        if (!validName(entry.name) || entry.isSymbolicLink() || (!entry.isFile() && !entry.isDirectory())) { listing.incomplete = true; continue; }
        try {
          const info = await lstat(join(path, entry.name), { bigint: true });
          items.push(metadata([...a.path, entry.name], info, root));
        } catch { listing.incomplete = true; }
      }
      await this.guarded(ctx);
      if (version(await lstat(path, { bigint: true })) !== listing.version) throw fail('stale_cursor');
    } catch (error) { await listing.directory.close().catch(() => {}); throw error; }
    let nextCursor: string | undefined;
    if (done) await listing.directory.close().catch(() => {});
    else { nextCursor = randomUUID(); listing.expires = Date.now() + LIFETIME; this.listings.set(nextCursor, listing); }
    return { items, coverage: { complete: !listing.incomplete, ...(listing.incomplete ? { reason: 'Unsupported or unavailable entries were omitted' } : {}) }, ...(nextCursor ? { nextCursor } : {}) };
  }
  private upload(a: any, ctx: WorkContext) {
    const upload = this.uploads.get(JSON.stringify([scope(ctx), a.rootId, a.transferId]));
    if (!upload) throw fail('not_found');
    if (upload.expires <= Date.now()) throw fail('transfer_expired');
    return upload;
  }
  private uploadView(upload: Upload) {
    return { transferId: upload.transferId, state: upload.state, nextOffset: String(upload.next), chunkBytes: CHUNK_BYTES, expiresAt: new Date(upload.expires).toISOString() };
  }
  private async stage(root: Root, parts: string[]) {
    const destination = await resolveEntry(root, parts, true);
    const temporary = join(dirname(destination), PRIVATE_PREFIX + randomUUID());
    const handle = await open(temporary, 'wx', 0o600);
    const id = identity(await handle.stat({ bigint: true }));
    await handle.close();
    return { temporary, identity: id };
  }
  private async publish(temporary: string, root: Root, parts: string[], disposition: string, ctx: WorkContext) {
    const destination = await resolveEntry(root, parts, true);
    if (disposition === 'replace') {
      try { if (!(await lstat(destination, { bigint: true })).isFile()) throw fail('conflict'); }
      catch (error: any) { if (error.code !== 'ENOENT') throw error; }
    }
    await this.guarded(ctx);
    // link() is an exclusive, atomic publication on all supported local filesystems.
    if (disposition === 'create') { await link(temporary, destination); await unlink(temporary); }
    else await rename(temporary, destination);
  }
  private async execute(op: string, a: any, ctx: WorkContext): Promise<any> {
    await this.guarded(ctx);
    const root = rootFor(ctx.connection);
    if (op === 'entries.list') return this.list(a, ctx, root);
    if (op === 'entries.get') {
      const path = await resolveEntry(root, a.path);
      return metadata(a.path, await lstat(path, { bigint: true }), root);
    }
    if (op === 'content.get') {
      const handle = await openRegular(await resolveEntry(root, a.path));
      try {
        const info = await handle.stat({ bigint: true });
        const size = Number(info.size), offset = a.offset === undefined ? 0 : number(a.offset);
        if (a.version && a.version !== version(info)) throw fail('stale_version');
        if (a.offset === undefined && size > CHUNK_BYTES) throw fail('range_required', { size: String(info.size) });
        if (offset > size) throw fail('invalid_range');
        const length = Math.min(a.length ?? size, size - offset);
        if (!Number.isInteger(length) || length < 0 || length > CHUNK_BYTES) throw fail('size_limit');
        const data = Buffer.alloc(length);
        let count = 0;
        while (count < length) {
          await this.guarded(ctx);
          const result = await handle.read(data, count, length - count, offset + count);
          if (!result.bytesRead) throw fail('stale_version');
          count += result.bytesRead;
        }
        if (version(await handle.stat({ bigint: true })) !== version(info)) throw fail('stale_version');
        return { offset: String(offset), data: data.toString('base64'), byteCount: count, size: String(info.size), eof: offset + count === size, version: version(info) };
      } finally { await handle.close(); }
    }
    if (op === 'uploads.get') return this.uploadView(this.upload(a, ctx));
    if (!root.write) throw fail('read_only');
    if (op === 'files.create' || op === 'files.replace') {
      const parts = segments(a.path); if (!parts.length) throw fail('invalid_path');
      const data = bytes(a.data);
      const stage = await this.stage(root, parts);
      try {
        const handle = await openRegular(stage.temporary, true);
        try { await handle.writeFile(data); await handle.sync(); } finally { await handle.close(); }
        await this.publish(stage.temporary, root, parts, op === 'files.create' ? 'create' : 'replace', ctx);
        return receipt();
      } finally { await unlink(stage.temporary).catch(() => {}); }
    }
    if (op === 'files.delete' || op === 'directories.create' || op === 'directories.delete') {
      const parts = segments(a.path); if (!parts.length) throw fail('invalid_path');
      const path = await resolveEntry(root, parts, op === 'directories.create');
      if (op !== 'directories.create') {
        const info = await lstat(path, { bigint: true });
        if (op === 'files.delete' ? !info.isFile() : !info.isDirectory()) throw fail('conflict');
      }
      await this.guarded(ctx);
      if (op === 'files.delete') await unlink(path);
      else if (op === 'directories.create') await mkdir(path);
      else await rmdir(path);
      return receipt();
    }
    if (op === 'uploads.begin') {
      const key = JSON.stringify([scope(ctx), a.rootId, a.transferId]);
      if (this.uploads.has(key)) throw fail('conflict');
      if (this.uploads.size >= 64) throw fail('rate_limited');
      const size = number(a.size); if (size > MAX_BYTES) throw fail('size_limit');
      const parts = segments(a.path); if (!parts.length) throw fail('invalid_path');
      const target = await resolveEntry(root, parts, true);
      try { await lstat(target); if (a.disposition === 'create') throw fail('conflict'); }
      catch (error: any) { if (error.code !== 'ENOENT') throw error; }
      await this.guarded(ctx);
      const stage = await this.stage(root, parts);
      this.uploads.set(key, { ...stage, owner: scope(ctx), root, transferId: a.transferId, path: parts, disposition: a.disposition, size, sha256: a.sha256, next: 0, expires: Date.now() + LIFETIME, state: 'staging' });
      return receipt(a.transferId);
    }
    if (op.startsWith('uploads.')) {
      const upload = this.upload(a, ctx);
      if (op === 'uploads.abort') {
        if (upload.state === 'committed') throw fail('conflict');
        await this.guarded(ctx);
        await unlink(upload.temporary).catch((error: any) => { if (error.code !== 'ENOENT') throw error; });
        upload.state = 'aborted'; return receipt(upload.transferId);
      }
      if (upload.state !== 'staging') throw fail('conflict');
      await resolveEntry(root, upload.path, true);
      const handle = await openRegular(upload.temporary, true);
      try {
        if (identity(await handle.stat({ bigint: true })) !== upload.identity) throw fail('conflict');
        if (op === 'uploads.chunk') {
          const data = bytes(a.data), offset = number(a.offset);
          if (createHash('sha256').update(data).digest('hex') !== a.sha256) throw fail('integrity_mismatch');
          if (offset < upload.next && offset + data.length <= upload.next) {
            const previous = Buffer.alloc(data.length);
            let read = 0;
            while (read < data.length) { const result = await handle.read(previous, read, data.length - read, offset + read); if (!result.bytesRead) throw fail('offset_conflict'); read += result.bytesRead; }
            if (!previous.equals(data)) throw fail('offset_conflict');
            return this.uploadView(upload);
          }
          if (offset !== upload.next) throw fail('offset_conflict');
          if (offset + data.length > upload.size) throw fail('size_limit');
          await this.guarded(ctx);
          let written = 0;
          while (written < data.length) {
            const result = await handle.write(data, written, data.length - written, offset + written);
            if (!result.bytesWritten) throw new Error('Filesystem operation outcome unavailable');
            written += result.bytesWritten;
          }
          upload.next += written; upload.expires = Date.now() + LIFETIME;
          return this.uploadView(upload);
        }
        if (op === 'uploads.commit') {
          if (upload.next !== upload.size || (await handle.stat()).size !== upload.size) throw fail('offset_conflict');
          const hash = createHash('sha256'), data = Buffer.alloc(CHUNK_BYTES);
          let completed = 0;
          while (completed < upload.size) {
            await this.guarded(ctx);
            const result = await handle.read(data, 0, Math.min(data.length, upload.size - completed), completed);
            if (!result.bytesRead) throw fail('integrity_mismatch');
            hash.update(data.subarray(0, result.bytesRead)); completed += result.bytesRead;
            ctx.progress?.(completed, upload.size); upload.expires = Date.now() + LIFETIME;
          }
          if (hash.digest('hex') !== upload.sha256) throw fail('integrity_mismatch');
          await handle.sync();
        } else throw fail('operation_not_supported');
      } finally { await handle.close(); }
      await this.publish(upload.temporary, root, upload.path, upload.disposition, ctx);
      upload.state = 'committed'; return receipt(upload.transferId);
    }
    throw fail('operation_not_supported');
  }
}
