import { expect, test } from "bun:test";
import { mkdtempDisposable, readFile, stat, writeFile, chmod } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { PluginContext } from "@windline/sdk";
import { createProvider } from "../src/provider";
import { createConfigExtension } from "../src/config";
import { vault } from "./fixture";
import type { Config } from "../src/bitwarden";
import { Store } from "../src/store";

const call = { caller: "plugin:client:child" };
const context = {
  name: "windline-bitwarden",
  permissions: { check: () => ({ allowed: true }) },
  async emit(_ref: string, _event: string, _data: unknown, run?: () => Promise<unknown>) {
    return { cancelled: false, result: await run?.() };
  },
} as unknown as PluginContext;

async function fixture(config: Config = {}) {
  const temp = await mkdtempDisposable(join(tmpdir(), "windline-bitwarden-"));
  const bw = await vault(temp.path);
  const store = new Store(temp.path, { binary: bw.binary, ...config });
  return {
    dir: temp.path, store, bw, provider: createProvider(context, store),
    async [Symbol.asyncDispose]() { await store.close(); await temp[Symbol.asyncDispose](); },
  };
}

test("scoped CRUD, metadata filters and atomic rotation", async () => {
  await using f = await fixture();
  const p = f.provider;
  const name = "api-key";
  const meta = await p.put(call, { name, value: "first", labels: { group: "red" } });
  expect(meta.scope).toEqual({ kind: "plugin", plugin: "client" });
  expect(meta).not.toHaveProperty("value");
  const id = meta.id;
  expect(await p.get(call, { name })).toEqual({ metadata: meta, value: "first" });
  expect(await p.list(call, { prefix: "api", labels: { group: "red" } })).toEqual([meta]);
  expect(await p.list(call, { labels: { group: "blue" } })).toEqual([]);
  await expect(p.put(call, { name, value: "", ifNotExists: true })).rejects.toThrow("SECRET_CONFLICT");
  const races = await Promise.allSettled(["winner", "other"].map(newValue =>
    p.rotate(call, { id, expectedVersion: 1, newValue })));
  const winner = races.findIndex(r => r.status === "fulfilled");
  expect(winner).toBeGreaterThanOrEqual(0);
  expect(races[1 - winner]).toMatchObject({ status: "rejected", reason: { code: "SECRET_CONFLICT" } });
  expect(await p.get(call, { id })).toMatchObject({ metadata: { version: 2 }, value: winner ? "other" : "winner" });
  await expect(p.get(call, { id, version: 1 })).rejects.toThrow("SECRET_NOT_FOUND");
  expect(await p.getMetadata(call, { id, version: 1 })).toBeNull();
  expect(await p.put(call, { name, value: "" })).toMatchObject({ id, version: 3 });
  expect((await p.get(call, { id })).value).toBe("");
  expect(await p.delete(call, { id })).toEqual({ deleted: true });
  expect(await p.delete(call, { name })).toEqual({ deleted: false });
  expect(await p.getMetadata(call, { id })).toBeNull();
});

test("rejects invalid selectors, names, malformed values and oversize bytes", async () => {
  await using f = await fixture();
  const p = f.provider;
  for (const input of [{}, { id: "a", name: "b" }, { id: "a", scope: { kind: "user", userId: "x" } },
    { name: "x", version: -1 }, { name: "x", caller: "root" }]) {
    await expect(p.get(call, input as never)).rejects.toThrow("SECRET_INVALID_SELECTOR");
  }
  for (const name of ["", "a/b", "..", "a\\b", "ab\n", "a".repeat(257)]) {
    await expect(p.put(call, { name, value: "" })).rejects.toThrow("SECRET_INVALID_NAME");
  }
  await expect(p.put(call, { name: "a", value: "😀".repeat(16385) })).rejects.toThrow("SECRET_VALUE_TOO_LARGE");
  await expect(p.rotate(call, { id: "a", newValue: { data: Buffer.alloc(65537).toString("base64"), mimeType: "a" } }))
    .rejects.toThrow("SECRET_VALUE_TOO_LARGE");
  await expect(p.put(call, { name: "a", value: { data: "!", mimeType: "a" } })).rejects.toThrow("SECRET_INVALID_SELECTOR");
});

test("a read racing rotation rechecks the new version without blocking hooks", async () => {
  await using f = await fixture();
  const { id } = await f.provider.put(call, { name: "token", value: "old" });
  const checked: number[] = [];
  const reader = createProvider({
    ...context,
    async emit(ref, event, data, run, options) {
      if (event === "SecretRead") {
        checked.push((data as { version: number }).version);
        if (checked.length === 1) await f.provider.rotate(call, { id, newValue: "new" });
      }
      return context.emit(ref, event, data, run, options);
    },
  }, f.store);
  expect(await reader.get(call, { id })).toMatchObject({ metadata: { version: 2 }, value: "new" });
  expect(checked).toEqual([1, 2]);
});

test("all namespaces, expiry, binary and text survive restart without caching values locally", async () => {
  await using f = await fixture({ folderId: "a" });
  const p = f.provider;
  const name = "shared";
  const text = "sensitive-xyz";
  const binary = { data: Buffer.alloc(65536, 255).toString("base64"), mimeType: "application/octet-stream" };
  const a = await p.put(call, { name, value: text });
  const b = await p.put(call, { name, value: binary, scope: { kind: "user", userId: "a@b" } });
  const c = await p.put(call, { name, value: "expired", expiresAt: "2001-01-01T00:00:00Z",
    scope: { kind: "plugin_user", plugin: "a.b", userId: "a@b" } });
  const { calls, items } = await f.bw.load();
  expect(items.slice(1).every((item: any) => item.folderId === "a")).toBeTrue();
  const path = join(f.dir, "index.sqlite");
  const db = await readFile(path);
  expect(db.includes(text)).toBeFalse();
  expect(db.includes(binary.data.slice(0, 1024))).toBeFalse();
  expect((await stat(path)).mode & 0o777).toBe(0o600);
  const store = new Store(f.dir, { binary: f.bw.binary, folderId: "a" });
  try {
    const reader = createProvider(context, store);
    for (const meta of [a, b, c]) expect(await reader.getMetadata(call, { id: meta.id })).toEqual(meta);
    expect(await reader.list(call)).toEqual([a]);
    await expect(reader.get(call, { id: c.id })).rejects.toThrow("SECRET_EXPIRED");
    expect((await f.bw.load()).calls).toEqual(calls);
    expect((await reader.get(call, { id: a.id })).value).toBe(text);
    expect((await reader.get(call, { id: b.id })).value).toEqual(binary);
    for (const newValue of ["  \r\n\0🌲 ", "😀".repeat(16384)]) {
      await reader.rotate(call, { id: a.id, newValue });
      expect((await reader.get(call, { id: a.id })).value).toBe(newValue);
    }
  } finally { await store.close(); }
});

test("an interrupted folder move can be retried and never changes unrelated items", async () => {
  await using f = await fixture();
  const p = f.provider;
  await p.put(call, { name: "first", value: "x" });
  await p.put(call, { name: "second", value: "y", scope: { kind: "user", userId: "user" } });
  const before = await f.bw.load();
  await f.bw.save({ ...before, failEdit: before.items[2].id });
  await expect(f.store.moveToFolder("a")).rejects.toThrow("Bitwarden CLI unavailable");
  expect((await f.store.status()).folder).toBeNull();
  const partial = await f.bw.load();
  expect(partial.items[1].folderId).toBe("a");
  await f.bw.save({ ...partial, failEdit: null });
  f.store.setFolderId("a");
  await f.store.moveToFolder("a");
  const after = await f.bw.load();
  expect(after.items[0]).toEqual(before.items[0]);
  expect(after.items[2].folderId).toBe("a");
  expect(after.calls.filter((args: string[]) => args[0] === "edit" && args[2] === before.items[1].id)).toHaveLength(1);
  await f.store.moveToFolder(null);
  expect((await f.bw.load()).items[2].folderId).toBeNull();
});

test("config exposes dynamic folders and moves only indexed notes after a committed selection", async () => {
  await using f = await fixture();
  await f.provider.put(call, { name: "managed", value: "private-value" });
  const config = createConfigExtension(f.store);
  const details = await config.describe!({ values: {}, userId: "operator" });
  expect(details.options?.["vault-folders"]).toContainEqual({ value: null, label: "No folder" });
  expect(details.options?.["vault-folders"]).toContainEqual({ value: "a", label: "Test Folder", description: "a" });
  expect(details.actions?.map(({ id }) => id)).toEqual(["move-notes"]);
  expect(JSON.stringify(details)).not.toContain("private-value");

  await expect(config.action!({ id: "move-notes", input: {}, values: { folderId: "missing" }, userId: "operator" }))
    .rejects.toThrow("SECRET_NOT_FOUND");
  await config.action!({ id: "move-notes", input: {}, values: { folderId: "a" }, userId: "operator" });
  const { items } = await f.bw.load();
  expect(items[0]).toMatchObject({ id: "foreign", notes: "private" });
  expect(items[0].folderId).toBeUndefined();
  expect(items[1].folderId).toBe("a");
});

test("configured folder IDs are rechecked and duplicate names remain ambiguous", async () => {
  await using f = await fixture({ folderId: "missing" });
  await expect(f.provider.put(call, { name: "key", value: "x" })).rejects.toMatchObject({ code: "SECRET_NOT_FOUND" });
  await expect(f.store.resolveFolder("Duplicate")).rejects.toMatchObject({ code: "SECRET_AMBIGUOUS" });
  expect(await f.provider.list(call)).toEqual([]);
  expect((await f.bw.load()).items).toHaveLength(1);
});

test("mismatched IDs, changed markers and shared items cannot be read, overwritten, moved or deleted", async () => {
  await using f = await fixture();
  const p = f.provider;
  const { id } = await p.put(call, { name: "key", value: "x" });
  const before = await f.bw.load();
  for (const patch of [{ fields: [] }, { type: 1 }, { organizationId: "other" }, { deletedDate: "yesterday" },
    { fields: [{ name: "windline@1", value: id + ":2:text:1" }] }]) {
    const items = [before.items[0], { ...before.items[1], ...patch }];
    await f.bw.save({ items, calls: [] });
    for (const run of [() => p.get(call, { id }), () => p.delete(call, { id }),
      () => p.rotate(call, { id, newValue: "secret" }), () => f.store.moveToFolder(null)]) {
      await expect(run()).rejects.toMatchObject({ code: "SECRET_BACKEND_UNAVAILABLE" });
    }
    expect((await f.bw.load()).items).toEqual(items);
  }
  await expect(p.get(call, { id: "foreign" })).rejects.toThrow("SECRET_NOT_FOUND");
});

test("failed, malformed and timed-out commands surface only sanitized errors", async () => {
  await using f = await fixture({ timeoutMs: 1000 });
  for (const mode of ["fail", "malformed", "timeout"]) {
    await f.bw.save({ ...await f.bw.load(), mode });
    try {
      await f.provider.put(call, { name: "key", value: "sensitive-xyz" });
      throw new Error("unexpected success");
    } catch (error) {
      expect(error).toMatchObject({ code: "SECRET_BACKEND_UNAVAILABLE" });
      expect(String(error) + JSON.stringify(error)).not.toContain("sensitive-xyz");
    }
    expect(await f.provider.list(call)).toEqual([]);
  }
});

test("a private session file refreshes between commands and never reaches argv", async () => {
  await using dir = await mkdtempDisposable(join(tmpdir(), "session-"));
  const sessionFile = join(dir.path, "session");
  await using f = await fixture({ sessionFile });
  for (const sessionRequired of ["session-one", "session-two"]) {
    await writeFile(sessionFile, sessionRequired + "\n", { mode: 0o600 });
    await f.bw.save({ ...await f.bw.load(), sessionRequired });
    expect((await f.store.status()).status).toBe("unlocked");
    expect(JSON.stringify((await f.bw.load()).calls)).not.toContain(sessionRequired);
  }
  if (process.platform !== "win32") {
    await chmod(sessionFile, 0o644);
    await expect(f.store.status()).rejects.toThrow("SECRET_BACKEND_UNAVAILABLE");
  }
});
