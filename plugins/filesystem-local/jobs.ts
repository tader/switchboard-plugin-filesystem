import { randomUUID } from 'node:crypto';
import type { FilesystemContext } from './types/api.d.ts';
import { Filesystem, scope, type WorkContext } from './filesystem.ts';
import { fail, publicError } from './paths.ts';

type Job = { owner: string; rootId: string; controller: AbortController; task?: Promise<void>; expires: number; view: {
  jobId: string; operation: string; state: 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled' | 'uncertain';
  createdAt: string; completedAt?: string; result?: unknown; code?: string; completedBytes?: string; totalBytes?: string;
} };
export class Jobs {
  private jobs = new Map<string, Job>();
  private closed = false;
  constructor(privateFilesystem: Filesystem) { this.filesystem = privateFilesystem; }
  private filesystem: Filesystem;
  private find(a: any, ctx: FilesystemContext) {
    const job = this.jobs.get(a.jobId);
    if (!job || job.owner !== scope(ctx) || job.rootId !== a.rootId || job.expires <= Date.now()) throw fail('not_found');
    return job;
  }
  async invoke(op: string, a: any, ctx: FilesystemContext): Promise<any> {
    await this.filesystem.guarded(ctx);
    if (op === 'jobs.get') return structuredClone(this.find(a, ctx).view);
    if (op === 'jobs.cancel') {
      const job = this.find(a, ctx);
      if (['queued', 'running'].includes(job.view.state)) job.controller.abort();
      // A cancellation request is accepted here; poll to learn whether completion won.
      return { status: 'accepted', resourceId: job.view.jobId };
    }
    if (this.closed) throw fail('source_unavailable');
    for (const [id, job] of this.jobs) if (job.expires <= Date.now() && job.view.completedAt) this.jobs.delete(id);
    if (this.jobs.size >= 32) throw fail('rate_limited');
    const controller = new AbortController();
    const job: Job = { owner: scope(ctx), rootId: a.rootId, controller, expires: Infinity, view: {
      jobId: randomUUID(), operation: a.operation, state: 'queued', createdAt: new Date().toISOString(),
    } };
    const work: WorkContext = { ...ctx, signal: controller.signal,
      checkAccess: () => ctx.checkAccess({ signal: controller.signal }),
      progress: (completed, total) => { job.view.completedBytes = String(completed); job.view.totalBytes = String(total); },
    };
    this.jobs.set(job.view.jobId, job);
    // Defer until the submitting invocation has returned its ordinary durable receipt.
    job.task = new Promise<void>(resolve => setImmediate(resolve)).then(async () => {
      try {
        controller.signal.throwIfAborted();
        job.view.state = 'running';
        job.view.result = await this.filesystem.run(a.operation.slice('filesystem.'.length), a.arguments, work);
        job.view.state = 'succeeded';
      } catch (error) {
        const safe = publicError(error);
        if (controller.signal.aborted) job.view.state = 'cancelled';
        else if ('definitive' in safe) { job.view.state = 'failed'; job.view.code = (safe as any).code; }
        else { job.view.state = 'uncertain'; job.view.code = 'outcome_unavailable'; }
      } finally {
        job.view.completedAt = new Date().toISOString(); job.expires = Date.now() + 30 * 60_000;
      }
    });
    return { status: 'accepted', resourceId: job.view.jobId };
  }
  async revoke(connectionId: string) {
    const owned = [...this.jobs.values()].filter(job => JSON.parse(job.owner)[0] === connectionId);
    for (const job of owned) job.controller.abort();
    await Promise.all(owned.map(job => job.task));
    for (const job of owned) this.jobs.delete(job.view.jobId);
  }
  async dispose() {
    this.closed = true;
    for (const job of this.jobs.values()) job.controller.abort();
    await Promise.all([...this.jobs.values()].map(job => job.task));
    this.jobs.clear();
  }
}
