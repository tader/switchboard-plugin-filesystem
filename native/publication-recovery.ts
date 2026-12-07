import { spawnNativeFolderWorker } from "./client.ts";
import { reconcileInlinePublication } from "./inline-publication.ts";
import { reconcileWindowsPublication } from "./windows/publication.ts";

type Request = { publicationId: string; currentBinding: unknown; neverDispatched?: boolean };
type Outcome = "completed" | "fenced" | "unresolved";

/** Use a separate worker for a recovery request. No settings or data-plane handlers are exposed. */
export function folderPublicationRecovery(options: unknown, platform = process.platform, open = spawnNativeFolderWorker) {
  return async (request: Request): Promise<Outcome> => {
    if (platform !== "darwin" && platform !== "linux" && platform !== "win32") return "unresolved";
    if (!/^[a-f0-9]{64}$/.test(request.publicationId)) return "unresolved";

    try {
      const worker = await open(options);
      let result: Outcome = "unresolved";
      try {
        if (platform !== "win32") {
          result = (await reconcileInlinePublication(worker, request)).state;
        } else {
          const outcome = await reconcileWindowsPublication(worker, {
            publicationId: request.publicationId, binding: request.currentBinding,
          });
          if (outcome !== "uncertain") result = outcome;
        }
      } finally {
        await worker.close();
      }
      return result;
    } catch {
      return "unresolved";
    }
  };
}
