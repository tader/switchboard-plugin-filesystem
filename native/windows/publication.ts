type PublicationWorker = {
  invoke(operation: string, input: unknown): unknown | Promise<unknown>;
};

type PublicationContext = {
  connection: { managedFolder?: { rootId: string; revision: string; allowWrite: boolean } };
  signal: AbortSignal;
  publicationId: string;
  checkAccess(): Promise<void>;
};

function reject(code: string) {
  return Object.assign(new Error(code), { code, definitive: true });
}

/** Call inside the provider operation while core holds its publication admission. */
export async function replaceWindowsFile(
  worker: PublicationWorker,
  context: PublicationContext,
  request: { rootId: string; revision: string; binding: unknown; name: string; bytes: Uint8Array },
) {
  const { publicationId } = context;
  const managed = context.connection.managedFolder;
  if (!publicationId || !managed?.allowWrite || managed.rootId !== request.rootId || managed.revision !== request.revision) {
    throw reject("permission_denied");
  }
  const { binding, name, bytes } = request;
  // The binding above is from the provider's private saved record.
  await context.checkAccess();
  if (context.signal.aborted) throw reject("permission_denied");

  let outcome: unknown;
  try {
    outcome = await worker.invoke("publication.replace", { publicationId, binding, name, bytes });
  } catch {
    // The worker may have completed the rename before its reply was lost.
    return { status: "uncertain" } as const;
  }
  if (outcome === "rejected") throw reject("source_unavailable");
  return { status: outcome === "published" ? "accepted" : "uncertain" } as const;
}
