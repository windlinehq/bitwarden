import {
  type ConfigExtension, type PluginContext,
  SECRET_MAX_VALUE_BYTES, SecretError,
  type PluginDefinition, type SecretScopeProvider,
} from "@windline/sdk";
import { createConfigExtension } from "./config";
import { eventSchemas, fail } from "./contract";
import type { Config, Folder } from "./bitwarden";
import { registerCli } from "./cli";
import { createProvider } from "./provider";
import { setupBitwarden, type SetupInvocation } from "./setup";
import { Store } from "./store";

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

async function setFolder(context: PluginContext, store: Store, token: string, selector?: string): Promise<{ folder: Folder | null; count: number }> {
  const current = await context.config.describe(token, context.name);
  const vaultOptions = current.options?.["vault-folders"];
  const availableFolders: Folder[] | null =
    !current.displays?.length && Array.isArray(vaultOptions)
      ? vaultOptions
          .filter((opt): opt is { value: string; label: string; disabled?: boolean } =>
            typeof opt.value === "string" && !opt.disabled)
          .map(({ value, label }) => ({ id: value, name: label }))
      : null;

  let resolvedKnown = false;
  let folder: Folder | null = null;

  if (selector === undefined) {
    await context.config.action(token, context.name, current.revision, "move-notes", {}, true);
    const configuredId = typeof current.values.folderId === "string" ? current.values.folderId : null;
    if (availableFolders !== null) {
      if (configuredId === null) {
        resolvedKnown = true;
        folder = null;
      } else {
        const match = availableFolders.find(f => f.id === configuredId);
        if (match) {
          resolvedKnown = true;
          folder = match;
        }
      }
    }
  } else {
    let folderId: string | null;
    if (selector === "--none") {
      folderId = null;
      resolvedKnown = availableFolders !== null;
      folder = null;
    } else if (availableFolders !== null) {
      const exact = availableFolders.find(f => f.id === selector);
      if (exact) {
        folderId = exact.id;
        resolvedKnown = true;
        folder = exact;
      } else {
        const matches = availableFolders.filter(f => f.name === selector);
        if (matches.length > 1) fail("SECRET_AMBIGUOUS");
        if (!matches.length) fail("SECRET_NOT_FOUND");
        folderId = matches[0].id;
        resolvedKnown = true;
        folder = matches[0];
      }
    } else {
      folderId = await store.resolveFolder(selector);
    }
    const updated = await context.config.patch(token, context.name, current.revision, { folderId });
    await context.config.action(token, context.name, updated.revision, "move-notes", {}, true);
  }

  if (resolvedKnown) {
    return { folder, count: await store.count() };
  }
  const status = await store.status();
  return { folder: status.folder ?? null, count: status.count };
}

async function runCli(store: Store, invocation: SetupInvocation) {
  const { args, context, userId, token, cli } = invocation;
  if (userId !== "root" || context.tokens.verify(token).userId !== "root") fail("SECRET_PERMISSION_DENIED");
  const admin = createProvider(context, store, true);
  const call = { caller: "root" };
  return registerCli({
    setup: host => setupBitwarden(invocation, host),
    status: () => store.status(),
    folders: () => store.folders(),
    folder: selector => setFolder(context, store, token, selector),
    async put(plugin, name) {
      const { id } = await admin.put(call, {
        name, scope: { kind: "plugin", plugin }, value: await readValue(), ifNotExists: true,
      });
      return `secret:${id}:${context.name}`;
    },
    async list(plugin) { return admin.list(call, { scope: { kind: "plugin", plugin } }); },
    async rotate(id) {
      return (await admin.rotate(call, { id, newValue: await readValue() })).version;
    },
    async delete(id) {
      return (await admin.delete(call, { id })).deleted;
    },
  })(args, cli);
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
      const cli = invocation.cli;
      if (cli?.isCancelled(error)) return cli.printError(error);
      if (error instanceof SecretError && error.code === "SECRET_BACKEND_UNAVAILABLE") {
        const message = "Bitwarden unavailable. Check bw, BW_SESSION and the vault contents. Run status to check the session.";
        if (cli) cli.io.err(cli.ui.color ? cli.ui.pc.red(cli.terminalLine(message)) : message);
        else console.error(message);
        return 1;
      }
      if (error instanceof SecretError && invocation.args[0] === "folder") {
        const message = "Choose an existing, unique folder. Run folders to see IDs.";
        if (cli) cli.io.err(cli.ui.color ? cli.ui.pc.red(cli.terminalLine(message)) : message);
        else console.error(message);
        return 1;
      }
      if (cli) return cli.printError(error);
      throw error;
    }
  },
} satisfies PluginDefinition;
