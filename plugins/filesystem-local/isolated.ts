// Files stay on the host. This module only supplies the service name.
export default function describe(_ctx: unknown, args: { action: string }) {
  if (args.action !== 'describe') throw Error('Use the filesystem contract');
  return { name: 'Local folders' };
}
