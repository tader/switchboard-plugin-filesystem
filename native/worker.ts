import { parentPort, workerData } from "node:worker_threads";
import { fileURLToPath } from "node:url";
import { loadNativeFolderHost } from "./load.ts";

type Request = { id: number; operation: string; input: unknown } | { close: true };

if (!parentPort) throw Error("Native folder worker requires an owning thread");
const port = parentPort;

// Resolve the package from the copied worker module, rather than the mutable
// installation path. A replacement provider gets a different worker generation.
const generation = fileURLToPath(new URL("../", import.meta.url));
try {
  const host = await loadNativeFolderHost(generation, workerData);
  let work = Promise.resolve();
  let closing = false;
  port.on("message", (request: Request) => {
    if (closing) return;
    if ("close" in request) {
      closing = true;
      void work.then(() => host.close()).then(
        () => { port.postMessage({ closed: true }); port.close(); },
        () => { port.postMessage({ unavailable: true }); port.close(); },
      );
      return;
    }
    work = work.then(async () => {
      try {
        const value = await host.invoke(request.operation, request.input);
        port.postMessage({ id: request.id, value });
      } catch {
        port.postMessage({ id: request.id, failed: true });
      }
    });
  });
  port.postMessage({ ready: true });
} catch {
  port.postMessage({ unavailable: true });
  port.close();
}
