import { basename } from 'node:path';
import type { ContractDefinition, FilesystemContext, FilesystemRoot, PluginContext, PluginInstance } from './types/api.d.ts';
import spec from './filesystem-v1.json' with { type: 'json' };
import { Filesystem } from './filesystem.ts';
import { Jobs } from './jobs.ts';
import { CHUNK_BYTES, MAX_BYTES, enroll, fail, inspectRoot, publicError, rootFor, segments } from './paths.ts';

const supported = Object.keys(spec.operations).filter(name => !['filesystem.files.append', 'filesystem.files.writeAt', 'filesystem.entries.rename'].includes(name));
const reads = new Set(['filesystem.roots.list', 'filesystem.entries.list', 'filesystem.entries.get', 'filesystem.content.get', 'filesystem.jobs.get']);
const control = new Set(['filesystem.jobs.submit', 'filesystem.jobs.cancel']);
export default function setup(_ctx: PluginContext): PluginInstance {
  const filesystem = new Filesystem(), jobs = new Jobs(filesystem);
  let closed = false;
  function operations(write: boolean) { return supported.filter(name => write || reads.has(name) || control.has(name)); }
  async function authorize(operation: string, a: any, connection: FilesystemContext['connection']) {
    if (closed) throw fail('source_unavailable');
    const root = rootFor(connection);
    await inspectRoot(root);
    if (operation === 'filesystem.roots.list') return;
    if (a.rootId !== root.rootId) throw fail('not_found');
    if (!supported.includes(operation)) throw fail('operation_not_supported');
    if (!root.write && !reads.has(operation) && !control.has(operation)) throw fail('read_only');
    for (const key of ['path', 'source', 'destination']) if (a[key] !== undefined) segments(a[key]);
    if (operation === 'filesystem.jobs.submit') {
      if (typeof a.operation !== 'string' || a.operation.startsWith('filesystem.jobs.') || a.operation === 'filesystem.roots.list' || !a.arguments || a.arguments.rootId !== a.rootId) throw fail('invalid_arguments');
      await authorize(a.operation, a.arguments, connection);
    }
  }
  const contracts: ContractDefinition = {
    version: 1,
    available(connection) {
      try { return closed ? [] : operations(rootFor(connection).write); } catch { return []; }
    },
    operations: Object.fromEntries(supported.map(operation => {
      const schema = spec.operations[operation as keyof typeof spec.operations];
      return [operation, {
        category: 'filesystem', readOnly: reads.has(operation) || operation === 'filesystem.uploads.get',
        inputSchema: { ...schema.input, definitions: spec.definitions }, outputSchema: { ...schema.output, definitions: spec.definitions },
        async authorize(a, context) {
          try { await authorize(operation, a, context.connection); } catch (error) { throw publicError(error); }
        },
        async invoke(a, context) {
          const live = context as FilesystemContext;
          try {
            await authorize(operation, a, live.connection);
            if (operation === 'filesystem.roots.list') {
              const root = rootFor(live.connection);
              const description: FilesystemRoot = { rootId: root.rootId, name: basename(root.path) || root.path, mode: root.write ? 'read-write' : 'read-only', operations: operations(root.write),
                capabilities: { nameComparison: 'provider', directories: 'real', persistentEmptyDirectories: true, emptyOnlyDelete: true, renameKinds: [], atomicRename: false, atomicReplace: true, versionPinnedReads: true,
                  uploadDispositions: root.write ? ['create', 'replace'] : [], resumeLifetimeMs: 30 * 60_000, restartSurvival: false },
                limits: { inlineBytes: CHUNK_BYTES, chunkBytes: CHUNK_BYTES, maxObjectBytes: String(MAX_BYTES) } };
              return { items: [description], coverage: { complete: true } };
            }
            return operation.startsWith('filesystem.jobs.') ? await jobs.invoke(operation.slice(11), a, live) : await filesystem.run(operation.slice(11), a, live);
          } catch (error) { throw publicError(error); }
        },
      }];
    })),
  };
  return { services: [{ id: 'filesystem-local', name: 'Local folders', contracts,
    authMethods: [{ id: 'folder', name: 'Share a folder', fields: [
      { key: 'folder', label: 'Folder', type: 'folder', required: true, description: 'A folder on the machine running Switchboard.' },
      { key: 'write', label: 'Allow write operations', type: 'boolean', default: false, description: 'Allow creating, replacing and deleting files and folders.' },
    ],
    async connect({ config }) {
      try {
        const root = await enroll(config.folder, config.write);
        return { credentials: { root }, config: { folder: root.path, write: root.write }, account: { label: basename(root.path) || root.path } };
      } catch { throw new Error('Choose an accessible local folder'); }
    },
    authorize() { throw new Error('Use the filesystem contract'); },
    async revoke(connection) { await jobs.revoke(connection.id); },
    }],
  }], async dispose() { closed = true; await jobs.dispose(); await filesystem.dispose(); } };
}
