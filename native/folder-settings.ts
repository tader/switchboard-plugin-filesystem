import { randomUUID } from "node:crypto";
import type { NativeFolderWorker } from "./client.ts";

type Location = { location: string; path?: string; unavailable?: true };
type Page = {
  name: string;
  path?: string;
  parent?: string;
  selection?: string;
  children: { name: string; location: string; selectable: boolean }[];
  nextCursor?: string;
};
type Prepared = { binding: unknown; pin: string };

/** Adapter for a qualified worker. The production plugin must negotiate readiness before offering it. */
export function nativeFolderSettings(worker: NativeFolderWorker) {
  const drafts = new WeakMap<AbortSignal, string>();
  let cleanupFailed = false;

  function assertCurrent(signal: AbortSignal) {
    signal.throwIfAborted();
    if (cleanupFailed) throw Error("Native folder cleanup is unresolved");
    worker.assertCurrent();
  }

  function draftFor(signal: AbortSignal) {
    assertCurrent(signal);
    const draft = drafts.get(signal);
    if (!draft) throw Error("Native folder draft unavailable");
    return draft;
  }

  function cleanup(operation: string, input: unknown) {
    // Cleanup is delivered to the same worker generation as the opened handle.
    // Once cleanup is uncertain this adapter must stop issuing further work.
    try {
      void Promise.resolve(worker.invoke(operation, input)).catch(() => { cleanupFailed = true; });
    } catch { cleanupFailed = true; }
  }

  return {
    async open({ currentBinding, signal }: { currentBinding?: unknown; signal: AbortSignal }) {
      assertCurrent(signal);
      if (drafts.has(signal)) throw Error("Native folder draft already exists");
      const draft = randomUUID();
      drafts.set(signal, draft);
      const retire = () => {
        drafts.delete(signal);
        cleanup("folders.closeDraft", { draft });
      };
      signal.addEventListener("abort", retire, { once: true });
      try {
        const location = await worker.invoke("folders.open", { draft, currentBinding }) as Location;
        assertCurrent(signal);
        return location;
      } catch (error) {
        if (drafts.has(signal)) retire();
        signal.removeEventListener("abort", retire);
        throw error;
      }
    },
    async browse({ location, cursor, signal }: { location: string; cursor?: string; signal: AbortSignal }) {
      const draft = draftFor(signal);
      const page = await worker.invoke("folders.browse", { draft, location, cursor }) as Page;
      assertCurrent(signal);
      return page;
    },
    async prepare(input: ({ selection: string } | { currentBinding: unknown }) & { allowWrite: boolean; signal: AbortSignal }) {
      const { signal, ...request } = input;
      const draft = draftFor(signal);
      // The worker retains the verified identity/policy pin through the core write.
      const prepared = await worker.invoke("folders.prepare", { draft, ...request }) as Prepared;
      const release = () => cleanup("folders.release", { draft, pin: prepared.pin });
      try { assertCurrent(signal); }
      catch (error) { release(); throw error; }
      return { binding: prepared.binding, assertCurrent: () => assertCurrent(signal), release };
    },
  };
}
