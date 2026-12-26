import { constants } from "node:fs";
import { access, lstat } from "node:fs/promises";
import { isAbsolute } from "node:path";
import { configPermissions, type ConfigPatch, type PluginCliHost, type PluginRunInvocation } from "@windline/sdk";
import { type Config, DEFAULT_TIMEOUT_MS, MAX_SESSION_FILE_BYTES, validId } from "./bitwarden";

// Older hosts can still run the existing CLI commands using the published SDK.
export type SetupInvocation = PluginRunInvocation & {
  readonly setupConfig?: { patch(input: ConfigPatch): Promise<void> };
};

async function sessionPrerequisite(path?: string): Promise<string> {
  if (!path) return Object.hasOwn(process.env, "BW_SESSION")
    ? "BW_SESSION is set in this process."
    : "For this environment, unlock with bw or configure a private session file.";
  if (!isAbsolute(path)) return "Use an absolute session-file path.";
  try {
    const info = await lstat(path);
    if (!info.isFile() || (process.platform !== "win32" && (info.mode & 0o077))) {
      return "Use a private regular file with owner-only access.";
    }
    if (info.size === 0 || info.size > MAX_SESSION_FILE_BYTES) return "Refresh the session file with bw unlock --raw.";
    await access(path, constants.R_OK);
    return "Session file is present and readable.";
  } catch {
    return "Session file is unavailable. Check its location and read access.";
  }
}

async function showSettings(cli: PluginCliHost, config: Config): Promise<void> {
  const binary = config.binary ?? "bw";
  cli.io.out(cli.keyValues([
    ["Bitwarden CLI", cli.terminalLine(binary)],
    ["Executable check", Bun.which(binary) ? "Found" : "Install bw or set its executable path."],
    ["Session source", config.sessionFile ? cli.terminalLine(config.sessionFile) : "BW_SESSION environment variable"],
    ["Session check", await sessionPrerequisite(config.sessionFile)],
    ["Command timeout", `${config.timeoutMs ?? DEFAULT_TIMEOUT_MS} ms`],
    ["Folder for new notes", config.folderId ? cli.terminalLine(config.folderId) : "No folder"],
  ]));
}

export async function setupBitwarden(invocation: SetupInvocation, cli: PluginCliHost): Promise<number> {
  const { context, setupConfig } = invocation;
  const current = context.config.get() as Config;
  const help = "Run windline plugin bitwarden status to verify the vault session and windline plugin bitwarden folders to find a folder ID.";
  await showSettings(cli, current);
  if (!setupConfig) {
    cli.io.out(`Upgrade Windline Core to save these settings from setup, or edit the [${context.name}] section of config.toml.`);
    cli.io.out(help);
    return 0;
  }

  const binary = await cli.prompts.text("Bitwarden CLI executable (blank uses bw on PATH)", {
    initialValue: current.binary, allowEmpty: true,
  });
  const sessionFile = await cli.prompts.text("Private session file path (blank uses BW_SESSION from the environment)", {
    initialValue: current.sessionFile, allowEmpty: true,
    validate: (path) => path && !isAbsolute(path) ? "Enter an absolute file path." : undefined,
  });
  const timeout = await cli.prompts.text(`Command timeout in milliseconds (blank uses ${DEFAULT_TIMEOUT_MS})`, {
    initialValue: current.timeoutMs?.toString(), allowEmpty: true,
    validate: (value) => value && (!/^\d+$/.test(value) || Number(value) < 1000 || Number(value) > 300000)
      ? "Enter a whole number from 1000 to 300000." : undefined,
  });
  const folderId = await cli.prompts.text("Folder ID for new notes (blank uses no folder)", {
    initialValue: current.folderId, allowEmpty: true,
    validate: (id) => id && !validId(id) ? "Enter an ID from windline plugin bitwarden folders." : undefined,
  });
  const next: Config = {
    binary: binary || undefined, sessionFile: sessionFile || undefined,
    timeoutMs: timeout ? Number(timeout) : undefined, folderId: folderId || undefined,
  };
  const fields = ["binary", "sessionFile", "timeoutMs", "folderId"] as const;
  const changed = fields.filter((field) => current[field] !== next[field]);
  if (changed.length) {
    cli.io.out("Proposed Bitwarden settings");
    await showSettings(cli, next);
    const principal = `plugin:${context.name}`;
    const nodes = [configPermissions.read(context.name), configPermissions.write(context.name)];
    if (context.permissions.resolvePrincipal(principal) &&
        nodes.some((permission) => !context.permissions.check({ principal, permission }).allowed)) {
      cli.io.err(`Grant the service user attached to ${principal} ${nodes.join(" and ")}, or edit config.toml as the operator.`);
      return 1;
    }
    if (!(await cli.prompts.confirm("Save these Bitwarden settings?", false))) return 0;
    const patch: ConfigPatch = Object.fromEntries(changed.map((field) => [field, next[field] ?? null]));
    await setupConfig.patch(patch);
    cli.io.out("Saved Bitwarden settings. Folder selection applies to new notes.");
    if (changed.some((field) => field !== "folderId")) {
      cli.io.out("Restart the Windline runtime to apply executable, session-source or timeout changes.");
    }
  }
  cli.io.out(help);
  return 0;
}
