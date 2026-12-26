# Switchboard local folders

Install one copy of the isolated plugin. The root and nested manifests provide the same service ID. Use Switchboard 0.26.0 or later for host-managed filesystem contracts and grants with `contractOnly`. See [Local folders](docs/setup.md) for permissions, supported operations and migration.

## Development

Use Node 24. Run `npm ci`, `npm run check` and `npm test`. For a disposable integration test of both manifests on macOS or Linux, run `node scripts/check-isolation.mjs /path/to/switchboard` with core dependencies installed.

The earlier native and Python implementations are retained for legacy verification. The isolated manifests load only the description module.
