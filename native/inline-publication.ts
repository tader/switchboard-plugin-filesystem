import type { NativeFolderWorker } from "./client.ts";

type Context = {
  connection: {
    managedFolder?: { rootId: string; allowWrite: boolean; revision: string };
    credentials: unknown;
  };
  signal: AbortSignal;
  publicationId: string;
  checkAccess(): Promise<void>;
};

type Rejected = { status: "rejected"; code: "conflict" | "source_unavailable" };
const reject = (code: string) => Object.assign(Error(code), { code, definitive: true });

/** Dormant managed inline publication handler. Core holds admission while this runs. */
export async function publishInline(
  worker: NativeFolderWorker,
  disposition: "create" | "replace",
  args: { rootId: string; path: string[]; data: string },
  context: Context,
): Promise<{ status: "accepted" }> {
  const { publicationId } = context;
  if (!publicationId) throw reject("permission_denied");
  const managed = context.connection.managedFolder;
  if (!managed || managed.rootId !== args.rootId) throw reject("not_found");
  if (!managed.allowWrite) throw reject("read_only");
  if (typeof args.data !== "string" || args.data.length > 699052) throw reject("invalid_path");
  const content = Buffer.from(args.data, "base64");
  if (content.length > 524288 || content.toString("base64") !== args.data) throw reject("invalid_path");

  context.signal.throwIfAborted();
  let prepared: { stage: string } | Rejected;
  try {
    prepared = await worker.invoke("publication.prepare", {
      currentBinding: context.connection.credentials,
      publicationId, disposition, path: args.path, data: content,
    }) as typeof prepared;
  } catch {
    throw Error("Native preparation outcome unavailable");
  }
  if ("status" in prepared) {
    if (prepared.code === "conflict") throw reject(prepared.code);
    throw Error("Native preparation outcome unavailable");
  }

  try {
    await context.checkAccess();
    if (context.signal.aborted) throw reject("permission_denied");
  } catch (error) {
    try {
      await worker.invoke("publication.discard", { publicationId, stage: prepared.stage });
    } catch {
      throw Error("Native stage cleanup unavailable");
    }
    throw error;
  }

  // There is no further asynchronous work before handing off to native rename.
  // A failure or lost result from this point must retain core's durable admission.
  let result: { status: "accepted" | "uncertain" } | Rejected;
  try {
    result = await worker.invoke("publication.publish", { publicationId, stage: prepared.stage }) as typeof result;
  } catch {
    throw Error("Native publication outcome unavailable");
  }
  if (result.status === "rejected" && result.code === "conflict") throw reject(result.code);
  if (result.status !== "accepted") throw Error("Native publication outcome unavailable");
  return { status: "accepted" };
}

export type PublicationRecovery = { state: "completed" | "fenced" | "unresolved" };

/** Recover with the original private binding from the durable core admission. Never replay a publish. */
export async function reconcileInlinePublication(
  worker: NativeFolderWorker,
  request: { publicationId: string; currentBinding: unknown; neverDispatched?: boolean },
): Promise<PublicationRecovery> {
  try {
    const result = await worker.invoke("publication.reconcile", request) as PublicationRecovery;
    if (result.state === "completed" || result.state === "fenced") return result;
  } catch { /* Missing worker or native evidence cannot resolve a durable admission. */ }
  return { state: "unresolved" };
}
