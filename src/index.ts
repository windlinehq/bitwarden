import {
  type ConfigExtension, type PluginContext,
  SECRET_MAX_VALUE_BYTES, SecretError,
  type PluginDefinition, type PluginRunInvocation, type SecretScopeProvider,
} from "@windline/sdk";
import { createConfigExtension } from "./config";
import { eventSchemas, fail } from "./contract";
import type { Config } from "./bitwarden";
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

async function setFolder(context: PluginContext, store: Store, token: string, selector?: string) {
  const current = await context.config.describe(token, context.name);
  if (selector === undefined) {
    await context.config.action(token, context.name, current.revision, "move-notes", {}, true);
  } else {
    const folderId = await store.resolveFolder(selector);
    const updated = await context.config.patch(token, context.name, current.revision, { folderId });
    await context.config.action(token, context.name, updated.revision, "move-notes", {}, true);
  }
  const status = await store.status();
  console.log(JSON.stringify({ folder: status.folder ?? null, count: status.count }));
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
    await setFolder(context, store, token, arg);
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

let active: { store: Store; provider: SecretScopeProvider; config: ConfigExtension; stopConfig: () => void } | undefined;
function runtime() {
  return active ?? fail("SECRET_BACKEND_UNAVAILABLE");
}

const config: ConfigExtension = {
  describe: query => runtime().config.describe!(query),
  action: invocation => runtime().config.action!(invocation),
};

const secrets: SecretScopeProvider = {
  describe: call => runtime().provider.describe!(call),
  put: (call, input) => runtime().provider.put(call, input),
  get: (call, input) => runtime().provider.get(call, input),
  getMetadata: (call, input) => runtime().provider.getMetadata(call, input),
  list: (call, filter) => runtime().provider.list(call, filter),
  rotate: (call, input) => runtime().provider.rotate(call, input),
  delete: (call, input) => runtime().provider.delete(call, input),
};

export default {
  config,
  scopes: { "secret@1": secrets },
  eventSchemas,
  init(context) {
    const store = new Store(context.dataDir, context.config.get() as unknown as Config);
    const stopConfig = context.config.onChange(next => {
      store.setFolderId(typeof next.folderId === "string" ? next.folderId : undefined);
    });
    active = {
      store,
      provider: createProvider(context, store),
      config: createConfigExtension(store),
      stopConfig,
    };
  },
  async unload() {
    const current = active;
    active = undefined;
    current?.stopConfig();
    await current?.store.close();
  },
  async run(invocation) {
    try { return await runCli(runtime().store, invocation); }
    catch (error) {
      if (error instanceof SecretError && error.code === "SECRET_BACKEND_UNAVAILABLE") {
        console.error("Bitwarden unavailable. Check bw, BW_SESSION and the vault contents. Run status to check the session.");
        return 1;
      }
      if (error instanceof SecretError && invocation.args[0] === "folder") {
        console.error("Choose an existing, unique folder. Run folders to see IDs.");
        return 1;
      }
      throw error;
    }
  },
} satisfies PluginDefinition;
