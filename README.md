# windline-bitwarden

A Windline `secret@1` provider for the [Bitwarden Password Manager CLI](https://bitwarden.com/help/cli/). Each secret lives in one personal Secure Note. The default vault folder is stored in Windline's `config.toml` and can be selected in the plugin's configuration view or from the Windline CLI.

## Install

Use a dedicated Bitwarden account or CLI profile accessible to the OS user running Windline. Install `bw` and log in with `bw login`. From this checkout, with a Windline home already set up, run

```sh
windline plugin install --local "$PWD" --copy
windline plugin bitwarden setup
export BW_SESSION="$(bw unlock --raw)"
windline plugin bitwarden status
```

Restart the Windline runtime after installation. The runtime needs the same CLI profile and an unlocked session. An export in a terminal only applies to processes started from that environment. The plugin never prompts for a master password or runs login, unlock or sync. Run `bw sync` after making changes from another client.

In a terminal, setup displays the current executable, session source, timeout and destination for new notes. Its prerequisite checks use executable discovery and session-file metadata. Run `status` to verify the unlocked vault and `folders` to look up a folder ID. Setup prompts for a file path when selecting a file-backed session. Enter only the path.

Saving from setup requires a Core version with the CLI setup config capability. If the plugin has an attached service user, it needs `config.plugins.windline-bitwarden.read` and `config.plugins.windline-bitwarden.write`. The terminal shows a summary and asks before saving. Restart the runtime after changing the executable, session source or timeout. Setup edits the default for new notes. Use the explicit move command below to relocate indexed notes. On older Core versions, make operator settings changes in `config.toml`.

### Service sessions

To keep the key out of the Windline process environment, set `sessionFile` to an absolute path in Windline's `config.toml`. For example, on Linux, with a private runtime directory owned by the service user, run

```sh
(umask 077 && bw unlock --raw > "$XDG_RUNTIME_DIR/windline-bw-session")
```

Use the actual path in the configuration. The plugin reads the file for each command and sets `BW_SESSION` only for the child. Refresh it after locking or signing out. On Unix, the file must be private to the owner, for example mode 0600. Anyone with the session key and access to the CLI profile can use the vault. Protect the session file and run only trusted plugins.

```toml
[windline-bitwarden]
sessionFile = "/run/user/1000/windline-bw-session"
# binary = "/usr/local/bin/bw"
# timeoutMs = 30000
```

## Choose the folder

Create the desired folder in Bitwarden first. In the Bitwarden plugin configuration, select **Vault folder** and save. The selection applies immediately to new secrets. To move existing Windline notes, run the **Move existing notes** configuration action after saving. The action rechecks the destination against the current vault folders.

Alternatively, the CLI can set the configured folder and move existing notes in one command. It accepts an ID or an exact, unique name.

```sh
windline plugin bitwarden folders
windline plugin bitwarden folder "Windline"
windline plugin bitwarden status
```

This writes the selected folder ID to `[windline-bitwarden].folderId` in `config.toml`, then moves all notes managed by this Windline home, including expired and user-scoped secrets. It preserves references, versions and values. Choose **No folder** or run `windline plugin bitwarden folder --none` to remove the assignment and move managed notes out of folders. Other vault items and secrets in other providers are untouched. Running `windline plugin bitwarden folder` without an argument retries the move to the currently configured folder.

Moves run one note at a time and can block other operations. If interrupted, some notes may already have moved. Repeat the action or CLI selection to finish; already moved notes are skipped. A missing destination blocks new writes. Choose another folder or restore the destination and sync.

For an operator-managed destination, set `folderId` in `[windline-bitwarden]` in `config.toml`. Use the folder ID so renames do not change the selection. Folder changes are live after the config commit. Run `windline plugin bitwarden folder` to move existing notes after a manual edit.

Clients need `config.plugins.windline-bitwarden.read` to see folder names, `config.plugins.windline-bitwarden.write` to change the selection, and `config.plugins.windline-bitwarden.action.move-notes` to move existing notes. Grant these permissions only to trusted operators. The Bitwarden CLI path and session file remain operator-only configuration and are not returned in client configuration values or descriptions.

## Give a plugin a secret

The operator CLI runs as Windline root. Redirect UTF-8 input from a protected source. The CLI removes one trailing newline and rejects empty input. Only the reference is printed.

```sh
windline plugin bitwarden put windline-search-exa api-key < /run/secrets/exa
```

Set the consumer's `apiKeySecret` to the returned `secret:<id>:windline-bitwarden`. Grant its Core user permission to read its namespace. For a new service user, run

```sh
windline user create exa-service
windline principal attach plugin:windline-search-exa exa-service
windline permission grant exa-service secret.plugin.windline-search-exa.read
```

Use the Windline ID from the reference or metadata listing for rotation and deletion.

```sh
windline plugin bitwarden list windline-search-exa
windline plugin bitwarden rotate "$id" < /run/secrets/replacement
windline plugin bitwarden delete "$id"
```

## Provider behavior

- Supports `describe`, `put`, `get`, `getMetadata`, `list`, `rotate` and `delete`. Use an ID alone or a name with an optional scope. The default is the calling plugin. Permissions follow the SDK's `secretPermissions.forScope` for plugin, user and plugin-user namespaces. Both metadata methods require list permission.
- SDK `put` replaces by name unless `ifNotExists` is true. CLI `put` always creates. Rotation edits the item in place, supports `expectedVersion` and retains the existing expiry by default. Only the current version is available. Deletion uses normal Bitwarden trash behavior.
- Ordinary text goes in Notes. Binary, long and whitespace-sensitive values use base64 with overflow in hidden custom fields on the same note. The SDK limit is 65,536 UTF-8 or decoded binary bytes. Only `get` returns a value. Hooks can cancel reads, writes and deletes. Events contain metadata only.
- The private index at `$WINDLINE_HOME/data/windline-bitwarden/index.sqlite` holds metadata and Bitwarden item IDs. Folder configuration lives only in `config.toml`. Keep the index with the Windline home and back it up. Metadata remains available while the vault is locked. Keep sensitive data out of names, labels and descriptions.
- Manage these notes through Windline. The index and vault are separate stores. A crash or timeout during a remote write can leave an unindexed note or mismatched versions. The provider rejects unexpected item IDs, types, markers and versions. Check the vault and index before retrying an uncertain write. Use one Windline home per set of notes.

## Development

With Bun and a sibling Windline Core checkout at `../core`, run `bun install --frozen-lockfile`, `bun run typecheck` and `bun test`. The tests run Core in temporary homes and use an isolated CLI substitute.
