import { vault } from "./fixture";
import { expect, test } from "bun:test";
import { createPluginCliHost, ensureHome, startCore } from "@windline/core";
import type { PluginContext, SecretMetadata } from "@windline/sdk";
import { mkdtempDisposable, symlink, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";

const name = "windline-bitwarden";
const root = resolve(import.meta.dir, "..");
const cli = resolve(root, "../core/bin/windline.ts");
const secret = "sensitive-xyz";
const replacement = "sensitive-abc";

async function fixture(cliInvocation = false) {
  const temp = await mkdtempDisposable(join(tmpdir(), "bitwarden-home-"));
  const home = temp.path;
  await ensureHome(home);
  const bw = await vault(home);
  await Bun.write(join(home, "config.toml"), `[windline-bitwarden]\nbinary = ${JSON.stringify(bw.binary)}`);
  await symlink(root, join(home, "plugins", name), "dir");
  const client = join(home, "plugins", "client");
  await Bun.write(join(client, "windline.json"), JSON.stringify({
    name: "client", entry: "index.ts", require: ["secret@1"],
    hooks: ["SecretRead", "SecretWrite", "SecretDelete", "SecretRotated"].map(event => "secret@1:" + event),
  }));
  const path = join(client, "index.ts");
  await Bun.write(path, `
    export const state = { events: [] };
    const observe = {
      check(envelope) { if (state.block === envelope.event) return { cancel: true }; },
      end(end) { state.events.push(end); }
    };
    export default {
      init(context) { state.context = context; },
      hooks: { "secret@1:SecretRead": observe, "secret@1:SecretWrite": observe,
               "secret@1:SecretDelete": observe, "secret@1:SecretRotated": observe },
    };
  `);
  const core = await startCore({ home, cliInvocation, log() {} });
  expect(core.rejected).toEqual([]);
  const state: { events: unknown[]; block?: string; context: PluginContext } = (await import(path)).state;
  const call = (method: string, input: unknown) => state.context.scopes.call("secret@1", name, method, input);
  function run(args: string[], stdin = "", success = true) {
    const result = Bun.spawnSync([process.execPath, cli, "plugin", "bitwarden", ...args], {
      env: { ...process.env, WINDLINE_HOME: home }, stdin: Buffer.from(stdin),
    });
    const output = result.stdout.toString() + result.stderr.toString();
    expect(output).not.toContain(secret);
    expect(output).not.toContain(replacement);
    expect(result.exitCode === 0, output).toBe(success);
    return result.stdout.toString().trim();
  }
  return {
    core, state, call, run, home, bw,
    async [Symbol.asyncDispose]() { await core.stop(); await temp[Symbol.asyncDispose](); },
  };
}

for (const stale of [false, true]) {
  test(`setup ${stale ? "rejects a stale revision" : "saves confirmed settings without opening the vault"}`, async () => {
    await using f = await fixture(true);
    const configPath = join(f.home, "config.toml");
    const original = await Bun.file(configPath).text();
    const sessionFile = join(f.home, "session");
    await writeFile(sessionFile, "fixture-session-contents", { mode: 0o600 });
    const p = f.core.permissions;
    if (stale) {
      p.createUser("bitwarden-service");
      p.attachPrincipal(`plugin:${name}`, "bitwarden-service");
    }
    const output: string[] = [];
    let approve = false;
    let prompts = 0;
    const host = createPluginCliHost({
      interactive: true,
      io: { out: line => output.push(line), err: line => output.push(line) },
      prompts: {
        async text(_message, options) {
          const position = prompts++ % 4;
          if (position === 0) expect(options?.initialValue).toBe(f.bw.binary);
          return [f.bw.binary, sessionFile, "12000", "a"][position]!;
        },
        async confirm(_message, initialValue) {
          expect(initialValue).toBe(false);
          if (approve && stale) await Bun.write(configPath, `${original}\nfolderId = "b"\n`);
          return approve;
        },
        async select() { throw new Error("Unexpected select prompt"); },
        async multiselect() { throw new Error("Unexpected multiselect prompt"); },
        async password() { throw new Error("Unexpected credential prompt"); },
      },
    });
    expect(await f.core.runPlugin(name, ["setup"], { ...host, interactive: false })).toBe(2);
    expect(await f.core.runPlugin(name, ["setup", "--json"], host)).toBe(2);
    expect(prompts).toBe(0);
    if (stale) {
      expect(await f.core.runPlugin(name, ["setup"], host)).toBe(1);
      expect(output.join("\n")).toContain("Grant the service user");
      for (const operation of ["read", "write"]) {
        p.grantUserPermission("bitwarden-service", `config.plugins.${name}.${operation}`);
      }
    }
    expect(await f.core.runPlugin(name, ["setup"], host)).toBe(0);
    expect(await Bun.file(configPath).text()).toBe(original);
    approve = true;
    expect(await f.core.runPlugin(name, ["setup"], host)).toBe(stale ? 1 : 0);
    const result = await Bun.file(configPath).text();
    if (stale) {
      expect(result).toBe(`${original}\nfolderId = "b"\n`);
      expect(output.join("\n")).toContain("revision is stale");
    } else {
      expect(result).toContain('folderId = "a"');
      expect(result).toContain(`sessionFile = ${JSON.stringify(sessionFile)}`);
      expect(result).toContain("timeoutMs = 12000");
    }
    expect((await f.bw.load()).calls).toEqual([]);
    expect(output.join("\n")).not.toContain("fixture-session-contents");
  });
}

test("Core permissions use the stored scope, hooks can cancel, and events are redacted", async () => {
  await using f = await fixture();
  const { call, state, core: { permissions: p, tokens } } = f;
  expect(state.context.scopes.providers("secret@1")).toEqual([name]);
  await expect(call("put", { name: "a", value: secret })).rejects.toThrow("SECRET_PERMISSION_DENIED");
  p.createUser("service");
  p.attachPrincipal("plugin:client", "service");
  p.grantUserPermission("service", "secret.plugin.client.*");
  const { id } = await call("put", { name: "a", value: secret }) as SecretMetadata;
  expect(await call("get", { id })).toMatchObject({ value: secret });
  p.denyUserPermission("service", "secret.plugin.client.read");
  await expect(call("get", { id })).rejects.toThrow("SECRET_PERMISSION_DENIED");
  expect(await call("getMetadata", { id })).toMatchObject({ name: "a" });
  p.removeUserDeny("service", "secret.plugin.client.read");
  for (const [event, method, input] of [
    ["SecretWrite", "rotate", { id, newValue: replacement }],
    ["SecretRead", "get", { id }],
    ["SecretDelete", "delete", { id }],
  ] as const) {
    state.block = event;
    await expect(call(method, input)).rejects.toThrow("SECRET_CANCELLED");
  }
  state.block = undefined;
  expect(await call("rotate", { id, newValue: replacement, expectedVersion: 1 })).toMatchObject({ id, version: 2 });
  expect(state.events.at(-1)).toMatchObject({ envelope: { event: "SecretRotated", data: { oldVersion: 1, newVersion: 2 } } });
  expect(await call("delete", { id })).toEqual({ deleted: true });

  const scope = { kind: "user", userId: "alice" };
  p.createUser("alice");
  p.grantUserPermission("alice", "secret.user.alice.*");
  p.grantUserPermission("service", "secret.user.alice.*");
  const { token } = tokens.mint({ userId: "alice" });
  const { delegation } = tokens.signDelegation({ token, plugin: name, permissions: ["secret.user.alice.write"] });
  const personal = await call("put", { scope, name: "key", value: secret, delegation }) as SecretMetadata;
  await expect(call("get", { id: personal.id, delegation })).rejects.toThrow("SECRET_PERMISSION_DENIED");
  await expect(call("put", { scope, name: "key", value: secret, delegation, ownerUserId: "eve" }))
    .rejects.toThrow("SECRET_PERMISSION_DENIED");
  const wrong = tokens.signDelegation({ token, plugin: "client" });
  await expect(call("get", { id: personal.id, delegation: wrong.delegation })).rejects.toThrow("SECRET_PERMISSION_DENIED");
  p.revokeUserPermission("service", "secret.user.alice.*");
  await expect(call("get", { id: personal.id })).rejects.toThrow("SECRET_PERMISSION_DENIED");
  const events = JSON.stringify(state.events);
  for (const sensitive of [secret, replacement, token, delegation]) expect(events).not.toContain(sensitive);
});

test("CLI selects a folder for existing and future notes without changing references", async () => {
  await using f = await fixture();
  const { permissions: p } = f.core;
  p.createUser("service");
  p.attachPrincipal("plugin:client", "service");
  p.grantUserPermission("service", "secret.plugin.client.read");
  const ref = f.run(["put", "client", "api"], secret + "\n");
  expect(ref).toMatch(/^secret:[0-9a-f-]+:windline-bitwarden$/);
  const id = ref.split(":")[1];
  f.run(["put", "client", "api"], replacement, false);
  expect(await f.call("get", { id })).toMatchObject({ value: secret });
  expect(JSON.parse(f.run(["folders"]))).toHaveLength(3);
  f.run(["folder", "Duplicate"], "", false);
  f.run(["folder", "missing"], "", false);
  f.run(["folder", "Test Folder"]);
  expect(JSON.parse(f.run(["status"]))).toEqual({ status: "unlocked", count: 1, folder: { id: "a", name: "Test Folder" } });
  f.run(["put", "client", "second"], secret);
  const { items, calls } = await f.bw.load();
  expect(items.map((item: any) => item.folderId)).toEqual([undefined, "a", "a"]);
  expect(JSON.stringify(calls)).not.toContain(secret);
  expect(items[1].notes).toBe(secret);
  expect(await f.call("get", { id })).toMatchObject({ value: secret });
  f.run(["rotate", id], replacement);
  f.run(["folder", "b"]);
  const moved = (await f.bw.load()).items;
  expect(moved.map((item: any) => item.folderId)).toEqual([undefined, "b", "b"]);
  expect(moved[1].id).toBe(items[1].id);
  expect(moved[1].notes).toBe(replacement);
  expect(JSON.parse(f.run(["list", "client"]))[0]).toMatchObject({ id, version: 2 });
  expect(await f.call("get", { id })).toMatchObject({ value: replacement });
  f.run(["delete", id]);
  await expect(f.call("get", { id })).rejects.toThrow("SECRET_NOT_FOUND");
}, 15000);

test("config permissions gate folder options and moving indexed notes", async () => {
  await using f = await fixture();
  const { permissions: p, tokens } = f.core;
  p.createUser("operator");
  p.attachPrincipal("plugin:client", "operator");
  const { token } = tokens.mint({ userId: "operator" });
  const config = f.state.context.config;
  await expect(config.describe(token, name)).rejects.toThrow();
  p.grantUserPermission("operator", "config.plugins.windline-bitwarden.read");
  p.grantUserPermission("operator", "config.plugins.windline-bitwarden.write");
  p.grantUserPermission("operator", "secret.plugin.client.write");
  await f.call("put", { name: "key", value: secret });
  const snapshot = await config.describe(token, name);
  expect(snapshot.options?.["vault-folders"]).toContainEqual({ value: "a", label: "Test Folder", description: "a" });
  expect((snapshot.schema.properties as Record<string, unknown>)?.folderId).toMatchObject({
    "x-windline": { editable: true, live: true, options: "vault-folders" },
  });
  expect(JSON.stringify(snapshot)).not.toContain(secret);
  expect(snapshot.values).not.toHaveProperty("binary");
  expect(snapshot.values).not.toHaveProperty("sessionFile");
  const saved = await config.patch(token, name, snapshot.revision, { folderId: "a" });
  expect(saved.values.folderId).toBe("a");
  expect((await f.bw.load()).items[1].folderId).toBeNull();
  await f.call("put", { name: "future", value: secret });
  expect((await f.bw.load()).items[2].folderId).toBe("a");
  await expect(config.action(token, name, saved.revision, "move-notes", {}, true)).rejects.toThrow();
  p.grantUserPermission("operator", "config.plugins.windline-bitwarden.action.move-notes");
  await config.action(token, name, saved.revision, "move-notes", {}, true);
  expect((await f.bw.load()).items[1].folderId).toBe("a");

  const current = await config.describe(token, name);
  const stale = await config.patch(token, name, current.revision, { folderId: "missing" });
  await expect(config.action(token, name, stale.revision, "move-notes", {}, true)).rejects.toThrow("Unknown or unavailable config action");
  expect((await f.bw.load()).items[1].folderId).toBe("a");
});
