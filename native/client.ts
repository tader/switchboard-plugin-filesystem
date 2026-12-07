import { Worker } from "node:worker_threads";
import type { NativeFolderHost } from "./load.ts";

type Reply = { ready: true } | { closed: true } | { unavailable: true } |
  { id: number; value: unknown } | { id: number; failed: true };

export interface NativeFolderWorker extends NativeFolderHost {
  assertCurrent(): void;
}

export async function spawnNativeFolderWorker(options: unknown): Promise<NativeFolderWorker> {
  const worker = new Worker(new URL("./worker.ts", import.meta.url), { workerData: options });
  const pending = new Map<number, { resolve(value: unknown): void; reject(error: Error): void }>();
  const ready = Promise.withResolvers<void>();
  const stopped = Promise.withResolvers<void>();
  let sequence = 0;
  let closing = false;
  let exited = false;
  let closeAcknowledged = false;

  function unavailable() {
    const error = Error("Native folder worker unavailable");
    ready.reject(error);
    for (const call of pending.values()) call.reject(error);
    pending.clear();
  }

  worker.on("message", (reply: Reply) => {
    if ("ready" in reply) { ready.resolve(); return; }
    if ("closed" in reply) { closeAcknowledged = true; return; }
    if ("unavailable" in reply) { unavailable(); return; }
    const call = pending.get(reply.id);
    if (!call) return;
    pending.delete(reply.id);
    if ("failed" in reply) call.reject(Error("Native folder operation failed"));
    else call.resolve(reply.value);
  });
  worker.on("error", unavailable);
  worker.once("exit", () => {
    exited = true;
    unavailable();
    stopped.resolve();
  });
  try { await ready.promise; }
  catch (error) {
    await stopped.promise;
    throw error;
  }

  function assertCurrent() {
    if (closing || exited) throw Error("Native folder worker unavailable");
  }
  return {
    assertCurrent,
    invoke(operation, input) {
      assertCurrent();
      if (pending.size >= 32) throw Error("Native folder worker busy");
      const id = ++sequence;
      const call = Promise.withResolvers<unknown>();
      pending.set(id, call);
      try { worker.postMessage({ id, operation, input }); }
      catch (error) { pending.delete(id); call.reject(error); }
      return call.promise;
    },
    async close() {
      if (!closing) {
        closing = true;
        if (!exited) worker.postMessage({ close: true });
      }
      await stopped.promise;
      if (!closeAcknowledged) throw Error("Native folder worker closed without acknowledgement");
    },
  };
}
