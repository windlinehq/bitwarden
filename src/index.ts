import {
  createSettingsProvider, SETTINGS_EDITABLE_FIELDS, SETTINGS_EVENT_SCHEMAS,
  type PluginContext, type SettingsScopeProvider, type SettingsProvider,
  SECRET_EDITABLE_FIELDS, SECRET_MAX_VALUE_BYTES, SecretError,
  type PluginDefinition, type PluginRunInvocation, type SecretScopeProvider,
} from "@windline/sdk";
import { eventSchemas, fail } from "./contract";
import { createProvider } from "./provider";
import { Store } from "./store";

const usage = `Usage
  windline plugin bitwarden status
  windline plugin bitwarden folders
  windline plugin bitwarden folder [<id-or-name>|--none]
  windline plugin bitwarden put <plugin> <name> < value.txt
  windline plugin bitwarden list <plugin>
  windline plugin bitwarden rotate <id> < value.txt
  windline plugin bitwarden delete <id>

Put creates a new secret. Use rotate to replace it. Values come from redirected UTF-8 stdin.`;

async function readValue() {
  if (process.stdin.isTTY) throw new Error("Redirect the secret into stdin.");
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    size += chunk.length;
    if (size > SECRET_MAX_VALUE_BYTES + 2) fail("SECRET_VALUE_TOO_LARGE");
    chunks.push(chunk);
  }
  const value = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(Buffer.concat(chunks)).replace(/\r?\n$/, "");
  if (!value) throw new Error("No value received on stdin.");
  return value;
}

async function runCli(store: Store, { args, context, userId, token }: PluginRunInvocation) {
  if (userId !== "root" || context.tokens.verify(token).userId !== "root") fail("SECRET_PERMISSION_DENIED");
  const admin = createProvider(context, store, true);
  const call = { caller: "root" };
  const [command, arg, name] = args;
  if (!args.length || command === "--help") {
    console.log(usage);
  } else if (command === "status" && args.length === 1) {
    console.log(JSON.stringify(await store.status()));
  } else if (command === "folders" && args.length === 1) {
    console.log(JSON.stringify(await store.folders(), null, 2));
  } else if (command === "folder" && args.length <= 2) {
    console.log(JSON.stringify(await store.setFolder(arg)));
  } else if (command === "put" && args.length === 3) {
    const { id } = await admin.put(call, {
      name, scope: { kind: "plugin", plugin: arg }, value: await readValue(), ifNotExists: true,
    });
    console.log(`secret:${id}:${context.name}`);
  } else if (command === "list" && args.length === 2) {
    console.log(JSON.stringify(await admin.list(call, { scope: { kind: "plugin", plugin: arg } }), null, 2));
  } else if (command === "rotate" && args.length === 2) {
    const { version } = await admin.rotate(call, { id: arg, newValue: await readValue() });
    console.log(`Rotated to version ${version}.`);
  } else if (command === "delete" && args.length === 2) {
    const { deleted } = await admin.delete(call, { id: arg });
    console.log(deleted ? "Deleted." : "No such secret.");
  } else {
    console.error(usage);
    return 2;
  }
  return 0;
}

function openSettings(context: PluginContext, store: Store) {
  return createSettingsProvider(context, {
    title: "Bitwarden",
    async items() {
      const configured = context.config.folderId ?? context.config.folder;
      if (configured) return [{
        kind: "display", type: "text", id: "managed", label: "Folder set in config.toml", text: String(configured),
      }];
      try {
        const { selected, folders } = await store.folderOptions();
        const options = folders.map(({ id, name }) => ({ value: id, label: name, description: id }));
        const missing = selected && !folders.some(f => f.id === selected);
        return [{
          kind: "input", mode: "configured", type: "select", id: "folder", label: "Vault folder",
          description: "Saving moves all existing Windline notes and sets the folder for new secrets.",
          options: [
            { value: "--none", label: "No folder" },
            ...(missing ? [{ value: selected, label: "Folder unavailable", disabled: true }] : []),
            ...options,
          ],
          value: selected ?? "--none",
        }];
      } catch {
        return [{
          kind: "display", type: "notice", tone: "warning", id: "unavailable", label: "Vault unavailable",
          text: "Check the Bitwarden CLI session and refresh to choose a folder.",
        }];
      }
    },
    async commit(patch) {
      if (Object.hasOwn(patch, "folder")) await store.setFolder(String(patch.folder ?? "--none"), true);
    },
  });
}

let active: { store: Store; provider: SecretScopeProvider; settings: SettingsProvider } | undefined;
function runtime() {
  return active ?? fail("SECRET_BACKEND_UNAVAILABLE");
}

const secrets: SecretScopeProvider = {
  describe: call => runtime().provider.describe!(call),
  put: (call, input) => runtime().provider.put(call, input),
  get: (call, input) => runtime().provider.get(call, input),
  getMetadata: (call, input) => runtime().provider.getMetadata(call, input),
  list: (call, filter) => runtime().provider.list(call, filter),
  rotate: (call, input) => runtime().provider.rotate(call, input),
  delete: (call, input) => runtime().provider.delete(call, input),
};

const settings: SettingsScopeProvider = {
  open: (call, input) => runtime().settings.scope.open(call, input),
  refresh: (call, input) => runtime().settings.scope.refresh(call, input),
  change: (call, input) => runtime().settings.scope.change(call, input),
  save: (call, input) => runtime().settings.scope.save(call, input),
  discard: (call, input) => runtime().settings.scope.discard(call, input),
  action: (call, input) => runtime().settings.scope.action(call, input),
  close: (call, input) => runtime().settings.scope.close(call, input),
};

export default {
  scopes: { "secret@1": secrets, "settings@1": settings },
  eventSchemas: { ...eventSchemas, ...SETTINGS_EVENT_SCHEMAS },
  editableFields: { ...SECRET_EDITABLE_FIELDS, ...SETTINGS_EDITABLE_FIELDS },
  init(context) {
    const store = new Store(context.dataDir, context.config);
    active = { store, provider: createProvider(context, store), settings: openSettings(context, store) };
  },
  async unload() {
    active?.settings.dispose();
    const store = active?.store;
    active = undefined;
    await store?.close();
  },
  async run(invocation) {
    try { return await runCli(runtime().store, invocation); }
    catch (error) {
      if (error instanceof SecretError && error.code === "SECRET_BACKEND_UNAVAILABLE") {
        console.error("Bitwarden unavailable. Check bw, BW_SESSION and the vault contents. Run status to check the session.");
        return 1;
      }
      if (error instanceof SecretError && invocation.args[0] === "folder") {
        console.error(error.code === "SECRET_CONFLICT"
          ? "Folder is managed in config.toml. Run folder without an argument to apply it."
          : "Choose an existing, unique folder. Run folders to see IDs.");
        return 1;
      }
      throw error;
    }
  },
} satisfies PluginDefinition;
