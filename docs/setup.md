---
title: Local folders
adminOnly: true
---

# Local folders

Share folders used by local applications you trust. If another local program moves a directory or adds another name for a file while Switchboard is using it, an in-flight operation can continue on the previously opened object, including after it has moved outside the folder. An editor and an upload can save different versions of the same note. The last successful replacement wins. A read-only share still allows local applications to change the folder.

## Host setup

Use a Switchboard build that includes filesystem v1. Set `SWITCHBOARD_SHARED_CONTRACTS=1` in the Switchboard server environment and restart it. For peer access, set it on both Switchboard instances and restart both. This setting enables filesystem contract calls and peer negotiation.

Run the server as an unprivileged user with access to the selected folders. On Linux, this build uses `/usr/bin/python3`, the kernel's `openat2` and filesystem support for statx birth time, exclusive rename and atomic replacement. Qualification used x86-64 Linux 7.0.14-14-pve and local ZFS.

On macOS, qualification used macOS 27.2.1 (26B131) on M1 arm64 and local case-insensitive APFS. Replacing a destination with an extended ACL returns `operation_not_supported` and preserves the original bytes and ACL.

On Windows, qualification used Windows 11 Pro 25H2 build 26200.9974 and local NTFS. Junction and hard-link rejection passed. Native file-symlink rejection remains unverified, and the fixture check was waived. Set the absolute path to Python 3 in **Plugins → Local folders**. Use `python -I windows_helper.py enroll C:\path\to\selected-folder notes read-only` to enroll a disposable folder. To qualify whole-file publication and staged transfers, enroll a disposable read/write root and enable **Windows publication preview**.

Install the plugin directory as `plugins/filesystem-local` in the Switchboard data directory. As the account running Switchboard, run the helper once for each root. The command prints a root record for the private configuration.

```sh
/usr/bin/python3 -I helper.py enroll /path/to/selected-folder notes read-write
```

Pick a fresh ID for each folder and use `read-only` for folders that connections should never change. Select disjoint directories. A writable root uses an owner-only `.switchboard-staging` directory created during enrollment. Keep that directory in place and out of local editor and sync workflows.

Generate a random enrollment key and its SHA-256 digest locally. For example, the following prints the key followed by the digest:

```sh
node -e 'const {randomBytes,createHash}=require("node:crypto");const key=randomBytes(32).toString("base64url");console.log(key);console.log(createHash("sha256").update(key).digest("hex"))'
```

Save an owner-only `plugin-data/filesystem-local/folders.json` in the Switchboard data directory. Put the complete records printed at enrollment in `roots`. Each connection profile can select several of those IDs and narrow a writable root to read-only. Use an arbitrary unique generation for the initial profile. Keep the enrollment key private and store only its digest in the file.

```json
{
  "roots": [],
  "profiles": [
    {
      "id": "editor",
      "generation": "initial-editor",
      "keyHash": "replace-with-the-64-character-hex-digest",
      "roots": { "notes": "read-write" }
    }
  ]
}
```

Restart Switchboard to load the configuration. In **Connect → Local folders**, use the enrollment key for the profile. Share the resulting connection and issue scoped tokens using the usual Switchboard controls. Clients see named root IDs and their effective modes. They use literal path segments and discover supported operations through the filesystem contract.

To revoke a profile for all its connections, remove it from the private configuration and restart. To change a profile's binding to a different enrolled folder, give it a new generation and create a fresh connection. When a selected directory is moved or replaced, verify and re-enroll the intended directory before granting access to it again.

## Transfers and failures

Use bounded ranges for large reads and staged uploads for large writes. A transfer can resume after the connection to a peer drops. Query upload status for the authoritative next byte offset. Restarting Switchboard clears unfinished stages. An idle stage expires after 30 minutes. Before retrying a write with an uncertain result, inspect the destination or current transfer status.

The adapter skips restricted listing entries and returns incomplete coverage. Links, mount redirects, special files, and multiply linked files are outside the exposed namespace. A destination that is busy or changes during validation may cause the operation to fail. The adapter serializes its own short filesystem operations across connections. Concurrent local editors continue to use normal filesystem saves.
