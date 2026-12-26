---
title: Local folders
adminOnly: true
---

# Local folders

Share a dedicated folder on macOS or Linux. Switchboard handles file operations directly. Plugin code receives no file contents, host paths, network or program permissions. Windows folder access is blocked in this version.

## Set up the host

Run Switchboard as a dedicated user. Choose a stable local directory owned by that user with permissions 0700 under trusted parent directories, outside the server data directory. Keep other writers, shared mounts, credentials, configuration and executables out of it. Back it up separately. The managed instance backup does not include shared folders.

Get the directory identity with `stat -f '%d:%i' /path/to/share` on macOS or `stat -c '%d:%i' /path/to/share` on Linux. Add a folder entry to `isolated-private/plugin-resources.json` in the server data directory. Preserve other entries. Replace the sample path, identity and user ID. For an installation from the repository root, use the source below including the final slash. For the nested variant append `plugins/filesystem-local`. For a manual installation use `manual`.

```json
{
  "folders": [{
    "plugin": "filesystem-local", "source": "tader/switchboard-plugin-filesystem/",
    "user": "example-user-id", "root": "files", "alias": "reports",
    "path": "/srv/reports", "directoryId": "123:456",
    "listing": true, "writable": false
  }]
}
```

Install one variant and approve folder listing. Add a new connection, enter the alias and enable listing. Allow only trusted clients to use the connection. Each authorized client can list and read the files.

## Optional writes

For new files, approve the creation feature, set `writable` and `clientCreate` to true in the entry and enable creation and its feature on the connection. For replacement and permanent deletion, approve the modification feature, also set `clientModify` to true and enable modification, creation and listing on the connection. The modification feature includes creation. Use a fresh idempotency key per change and reuse it only to retry that same change.

Replacement is not atomic. A file can briefly be absent. If the operation is interrupted or another process writes concurrently, stop writes and inspect the folder, including hidden `.previous-` and `.pending-` files, before retrying. Do not remove recovery files until you have verified the contents and backup.

## Upgrade and limits

Earlier connections, helper settings and folder profiles are not imported. Create fresh connections and assign client access again. The original files stay in place. Keep the old configuration until you have checked access.

Use up to 1,000 entries. Only direct regular files with one link and at most 48 KiB are supported. Names may contain ASCII letters, digits, underscores, hyphens and dots, with no initial dot. The maximum length is 180 characters. Subdirectories, renames, staged transfers and jobs are unavailable.
