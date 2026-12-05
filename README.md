# Switchboard local folders

A Switchboard plugin implementing filesystem v1 for enrolled ordinary folders. Setup and the local trust boundary are documented in [Local folders](docs/setup.md).

## Build inputs

The plugin runs directly under Node 24 and uses the host's Python 3 and C library for the native worker. It has no package installation step. For a local install, copy `plugin.json`, `package.json`, `index.ts`, `helper.py`, `windows_helper.py`, `filesystem-v1.json`, and `docs/` to the plugin directory. Use a Switchboard build with the filesystem contract enabled. The schema snapshot SHA-256 is `5284ff82df26ce54baaee2cdfb35ab6d95b756fede6255be354202cc5d96b84a`.

This source includes Linux and Darwin backends. Darwin requires native qualification, especially APFS lookup, exclusive rename, private staging and ACL behavior. The Windows qualification worker uses NTFS directory handles for lookup and mutations. Whole-file publication and upload staging are available behind an administrator preview setting for disposable NTFS folders. Native verification remains pending.

## Verification

Run the Linux harness from the parent directory of the plugin checkout. Pass the path to a Switchboard checkout with dependencies installed and the approved filesystem contract revision. The test starts disposable Switchboard instances, installs the plugin, uses the reusable conformance driver, and checks native behavior through ordinary direct and peered calls. It requires Vim. Add the environment variable for the 5 GiB variant, which also requires `sha256sum`, roughly 11 GiB of free disk, and time for 10,240 calls.

```sh
node filesystem-local/verification/linux.ts ./switchboard
FILESYSTEM_LARGE_TRANSFER=1 node filesystem-local/verification/linux.ts ./switchboard
python3 filesystem-local/verification/worker.py
```

The normal-call harness also supports native qualification on macOS and Windows. On Windows, use an NTFS scratch location and set `FILESYSTEM_TEST_PYTHON` to the absolute Python executable path. The Windows run requires permission to create symbolic links. If Vim is outside `PATH`, set `FILESYSTEM_TEST_VIM` to its executable. On macOS, set `FILESYSTEM_TEST_PYTHON` if you use a different interpreter to enroll the roots.

On Windows, run `python filesystem-local/verification/windows.py` from a local NTFS volume for additional native worker checks. Use `--publication` to exercise private staging and ACL-aware publication.
