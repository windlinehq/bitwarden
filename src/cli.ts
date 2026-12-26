import type { CliDocSpec, PluginCliHost } from "@windline/sdk";
import type { Folder } from "./bitwarden";

export interface BitwardenCliActions {
  setup(cli: PluginCliHost): Promise<number>;
  status(): Promise<unknown>;
  folders(): Promise<readonly Folder[]>;
  folder(selector?: string): Promise<{ folder: Folder | null; count: number }>;
  put(plugin: string, name: string): Promise<string>;
  list(plugin: string): Promise<readonly { id: string; name: string; version: number }[]>;
  rotate(id: string): Promise<number>;
  delete(id: string): Promise<boolean>;
}

const commands = ["setup", "status", "folders", "folder", "put", "list", "rotate", "delete"] as const;
type Command = typeof commands[number];

export const bitwardenCliDoc: CliDocSpec = {
  title: "Windline Bitwarden",
  command: "windline plugin bitwarden",
  summary: "Manage the Bitwarden vault used for Windline secrets.",
  sections: [
    { title: "Vault", commands: [
      { name: "setup", hint: "Check prerequisites and configure Bitwarden for new secrets", tip: "Run in a terminal. Use folders to look up a destination ID and status to verify the vault session." },
      { name: "status", hint: "Show vault and indexed secret status" },
      { name: "folders", hint: "List available vault folders" },
      { name: "folder", hint: "Select a folder and move managed notes", args: "[<id-or-name>|--none]" },
    ] },
    { title: "Secrets", commands: [
      { name: "put", hint: "Create a secret from redirected stdin", args: "<plugin> <name> < value.txt" },
      { name: "list", hint: "List secret metadata for a plugin", args: "<plugin>" },
      { name: "rotate", hint: "Replace a secret from redirected stdin", args: "<id> < value.txt" },
      { name: "delete", hint: "Delete a secret by ID", args: "<id>" },
    ] },
  ],
  tip: "Secret values must come from redirected UTF-8 stdin. The CLI never prompts for or prints values.",
};

const usage = `Usage
  windline plugin bitwarden setup
  windline plugin bitwarden status
  windline plugin bitwarden folders
  windline plugin bitwarden folder [<id-or-name>|--none]
  windline plugin bitwarden put <plugin> <name> < value.txt
  windline plugin bitwarden list <plugin>
  windline plugin bitwarden rotate <id> < value.txt
  windline plugin bitwarden delete <id>

Put creates a new secret. Use rotate to replace it. Values come from redirected UTF-8 stdin.`;

function out(cli: PluginCliHost | undefined, line: string) { cli ? cli.io.out(line) : console.log(line); }
function err(cli: PluginCliHost | undefined, line: string) { cli ? cli.io.err(line) : console.error(line); }
function json(value: unknown) { return JSON.stringify(value, null, 2); }
function safe(value: unknown, cli: PluginCliHost) {
  const text = typeof value === "string" ? value : JSON.stringify(value) ?? String(value);
  return cli.terminalLine(text);
}

function usageFailure(cli: PluginCliHost | undefined, message: string, topic?: readonly string[]): number {
  if (cli?.interactive) return cli.printUsageError(message, bitwardenCliDoc, topic);
  err(cli, usage);
  return 2;
}

function runtimeFailure(cli: PluginCliHost | undefined, error: unknown): number {
  if (!cli) throw error;
  return cli.printError(error);
}

async function promptPlugin(cli: PluginCliHost): Promise<string> {
  return cli.prompts.text("Plugin name");
}

async function pickSecret(cli: PluginCliHost, actions: BitwardenCliActions): Promise<string | undefined> {
  const plugin = await promptPlugin(cli);
  const secrets = await actions.list(plugin);
  if (!secrets.length) {
    out(cli, cli.emptyHint("No secrets found for that plugin."));
    return undefined;
  }
  return cli.prompts.select("Choose a secret", secrets.map((item) => ({
    value: item.id,
    label: safe(item.name, cli),
    hint: safe(item.id, cli),
  })), true);
}

export function registerCli(actions: BitwardenCliActions) {
  return async (inputArgs: readonly string[], cli?: PluginCliHost): Promise<number> => {
    const topic = cli?.parseHelpTopic(inputArgs, bitwardenCliDoc)
      ?? (inputArgs[0] === "help" ? inputArgs.slice(1)
        : inputArgs.length === 1 && (inputArgs[0] === "--help" || inputArgs[0] === "-h") ? []
        : inputArgs.length === 2 && (inputArgs[1] === "--help" || inputArgs[1] === "-h") ? [inputArgs[0]!]
        : undefined);
    if (topic) {
      if (!topic.length && !cli?.interactive) { out(cli, usage); return 0; }
      if (cli) {
        const rendered = cli.renderHelp(bitwardenCliDoc, topic);
        if (rendered) { out(cli, rendered); return 0; }
        err(cli, cli.ui.pc.red("Unknown help topic. Try windline plugin bitwarden --help."));
        return 2;
      }
      if (topic.length === 0 || commands.includes(topic[0] as Command)) { out(undefined, usage); return 0; }
      err(undefined, "Unknown help topic. Try windline plugin bitwarden --help.");
      return 2;
    }

    let args = [...inputArgs];
    let fromMenu = false;
    try {
      if (!args.length) {
        if (!cli?.interactive) { out(cli, usage); return 0; }
        const picked = await cli.browseMenu(bitwardenCliDoc);
        if (!picked) return 0;
        args = picked;
        fromMenu = true;
        if (args[0] === "folder") {
          const folders = await actions.folders();
          const selected = await cli.prompts.select("Choose a vault folder", [
            { value: "--none", label: "No folder" },
            ...folders.map((folder) => ({ value: folder.id, label: safe(folder.name, cli), hint: safe(folder.id, cli) })),
          ], true);
          args.push(selected);
          const description = selected === "--none" ? "no vault folder" : `vault folder ${selected}`;
          if (!(await cli.prompts.confirm(`Move managed Secure Notes to ${description}?`, false))) return 0;
        } else if (args[0] === "put") {
          args.push(await promptPlugin(cli), await cli.prompts.text("New secret name"));
        } else if (args[0] === "list") {
          args.push(await promptPlugin(cli));
        } else if (args[0] === "rotate" || args[0] === "delete") {
          const id = await pickSecret(cli, actions);
          if (!id) return 0;
          args.push(id);
          if (!(await cli.prompts.confirm(args[0] === "delete" ? "Delete this secret?" : "Replace this secret?", false))) return 0;
        }
      }
    } catch (error) {
      return runtimeFailure(cli, error);
    }

    const [command, arg, name, extra] = args;
    if (!commands.includes(command as Command)) return usageFailure(cli, `Unknown Bitwarden command "${command ?? ""}".`, []);
    if (fromMenu && (command === "put" || command === "rotate") && process.stdin.isTTY) {
      const commandArgs = command === "put" ? `${arg} ${name}` : arg;
      return usageFailure(cli, `Use redirected stdin for the secret value: windline plugin bitwarden ${command} ${commandArgs} < value.txt`, [command]);
    }
    if (command === "setup" && args.length === 1) {
      if (!cli?.interactive) {
        err(cli, "Setup requires a terminal. Run windline plugin bitwarden status to inspect the vault session.");
        return 2;
      }
      try { return await actions.setup(cli); }
      catch (error) { return runtimeFailure(cli, error); }
    }
    if (command === "status" && args.length === 1) {
      try {
        const result = await actions.status();
        if (cli?.interactive && result && typeof result === "object" && !Array.isArray(result)) {
          out(cli, cli.keyValues(Object.entries(result as Record<string, unknown>).map(([key, value]) => [key, safe(value, cli)])));
        } else out(cli, JSON.stringify(result));
        return 0;
      } catch (error) { return runtimeFailure(cli, error); }
    }
    if (command === "folders" && args.length === 1) {
      try {
        const folders = await actions.folders();
        out(cli, cli?.interactive
          ? folders.length ? cli.table(["ID", "Name"], folders.map((folder) => [safe(folder.id, cli), safe(folder.name, cli)])) : cli.emptyHint("No folders found.")
          : json(folders));
        return 0;
      } catch (error) { return runtimeFailure(cli, error); }
    }
    if (command === "folder" && args.length <= 2) {
      try {
        const result = await actions.folder(arg);
        out(cli, cli?.interactive
          ? cli.keyValues([["Folder", result.folder ? safe(result.folder.name, cli) : "No folder"], ["Managed notes", String(result.count)]])
          : JSON.stringify(result));
        return 0;
      } catch (error) { return runtimeFailure(cli, error); }
    }
    if (command === "put" && args.length === 3) {
      try { out(cli, await actions.put(arg!, name!)); return 0; }
      catch (error) { return runtimeFailure(cli, error); }
    }
    if (command === "list" && args.length === 2) {
      try {
        const secrets = await actions.list(arg!);
        out(cli, cli?.interactive
          ? secrets.length ? cli.table(["ID", "Name", "Version"], secrets.map((item) => [safe(item.id, cli), safe(item.name, cli), String(item.version)])) : cli.emptyHint("No secrets found.")
          : json(secrets));
        return 0;
      } catch (error) { return runtimeFailure(cli, error); }
    }
    if (command === "rotate" && args.length === 2 && extra === undefined) {
      try {
        const version = await actions.rotate(arg!);
        out(cli, `Rotated to version ${version}.`);
        return 0;
      } catch (error) { return runtimeFailure(cli, error); }
    }
    if (command === "delete" && args.length === 2) {
      try {
        const deleted = await actions.delete(arg!);
        out(cli, deleted ? "Deleted." : "No such secret.");
        return 0;
      } catch (error) { return runtimeFailure(cli, error); }
    }
    return usageFailure(cli, `Check the arguments for ${command}.`, [command]);
  };
}
