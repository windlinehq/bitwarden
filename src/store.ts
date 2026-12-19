import { Database } from "bun:sqlite";
import { chmodSync, closeSync, constants, lstatSync, mkdirSync, openSync } from "node:fs";
import { join } from "node:path";
import { SecretError, type SecretMetadata, type SecretScope, type SecretValue } from "@windline/sdk";
import { Bitwarden, readValue, type Config } from "./bitwarden";
import { fail, namespace } from "./contract";

type Row = { metadata: string; itemId: string };
const unavailable = () => fail("SECRET_BACKEND_UNAVAILABLE");

export class Store {
  private readonly db: Database;
  private readonly bw: Bitwarden;
  private tail = Promise.resolve();
  private closed = false;

  constructor(dir: string, config: Config = {}) {
    this.bw = new Bitwarden(config);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (!lstatSync(dir).isDirectory()) unavailable();
    chmodSync(dir, 0o700);
    const path = join(dir, "index.sqlite");
    closeSync(openSync(path, constants.O_CREAT | constants.O_RDWR | constants.O_NOFOLLOW, 0o600));
    chmodSync(path, 0o600);
    this.db = new Database(path, { strict: true });
    this.db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA synchronous = FULL;
      CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY CHECK (id = 1), folderId TEXT);
      CREATE TABLE IF NOT EXISTS secrets (
        id TEXT PRIMARY KEY, scope TEXT NOT NULL, name TEXT NOT NULL,
        metadata TEXT NOT NULL, itemId TEXT NOT NULL UNIQUE, UNIQUE(scope, name)
      );
    `);
  }

  async close() {
    this.closed = true;
    await this.tail;
    this.db.close();
  }

  // Hooks run outside the queue. Serialize bw access with the operator CLI
  // too, and re-check the selected version once we hold the database lock.
  private run<T>(work: () => T | Promise<T>): Promise<T> {
    if (this.closed) return Promise.reject(new SecretError("SECRET_BACKEND_UNAVAILABLE", "Store closed"));
    const task = this.tail.then(async () => {
      try {
        this.db.exec("BEGIN IMMEDIATE");
        const result = await work();
        this.db.exec("COMMIT");
        return result;
      } catch (error) {
        if (this.db.inTransaction) this.db.exec("ROLLBACK");
        if (error instanceof SecretError) throw error;
        return unavailable();
      }
    });
    this.tail = task.then(() => {}, () => {});
    return task;
  }

  private selectedId() {
    return this.db.query<{ folderId: string | null }, []>("SELECT folderId FROM settings").get()?.folderId;
  }

  folderOptions() {
    return this.run(async () => ({ folders: await this.bw.folders(), selected: this.selectedId() }));
  }

  private async target() {
    const { folder, folderId } = this.bw.config;
    if (folder) return this.bw.folder(folder);
    const id = folderId ?? this.selectedId();
    return id ? this.bw.folder(id, true) : null;
  }

  status() {
    return this.run(async () => {
      const status = await this.bw.status();
      const count = this.db.query<{ n: number }, []>("SELECT count(*) AS n FROM secrets").get()!.n;
      return { status, count, ...(status === "unlocked" && { folder: await this.target() }) };
    });
  }

  folders() {
    return this.run(() => this.bw.folders());
  }

  setFolder(selector?: string, byId = false) {
    return this.run(async () => {
      if (selector !== undefined && (this.bw.config.folder || this.bw.config.folderId)) fail("SECRET_CONFLICT");
      const folder = selector === undefined ? await this.target() :
        selector === "--none" ? null : await this.bw.folder(selector, byId);
      const folderId = folder?.id ?? null;
      const rows = this.db.query<Row, []>("SELECT metadata, itemId FROM secrets").all();
      // Bitwarden cannot move a batch atomically. Moves are idempotent, so a
      // retry after interruption skips notes already in the destination.
      for (const row of rows) {
        const metadata: SecretMetadata = JSON.parse(row.metadata);
        const note = await this.bw.get(row.itemId, metadata);
        await this.bw.move(note, metadata, folderId);
      }
      if (selector !== undefined) this.db.run("INSERT OR REPLACE INTO settings VALUES (1, ?)", [folderId]);
      return { folder, count: rows.length };
    });
  }

  private row(id: string) {
    return this.db.query<Row, [string]>("SELECT metadata, itemId FROM secrets WHERE id = ?").get(id);
  }

  private named(scope: SecretScope, name: string) {
    return this.db.query<Row, [string, string]>("SELECT metadata, itemId FROM secrets WHERE scope = ? AND name = ?")
      .get(namespace(scope), name);
  }

  find(selector: { id: string } | { name: string; scope: SecretScope }): Promise<SecretMetadata | null> {
    return this.run(() => {
      const row = "id" in selector ? this.row(selector.id) : this.named(selector.scope, selector.name);
      return row ? JSON.parse(row.metadata) : null;
    });
  }

  list(scope: SecretScope): Promise<SecretMetadata[]> {
    return this.run(() => this.db.query<{ metadata: string }, [string]>(
      "SELECT metadata FROM secrets WHERE scope = ? ORDER BY name"
    ).all(namespace(scope)).map(row => JSON.parse(row.metadata)));
  }

  private current(metadata: SecretMetadata) {
    const row = this.row(metadata.id);
    if (!row || JSON.parse(row.metadata).version !== metadata.version) fail("SECRET_CONFLICT");
    return this.bw.get(row.itemId, metadata);
  }

  get(metadata: SecretMetadata) {
    return this.run(async () => {
      const expired = () => metadata.expiresAt && Date.parse(metadata.expiresAt) <= Date.now();
      if (expired()) fail("SECRET_EXPIRED");
      const note = await this.current(metadata);
      if (expired()) fail("SECRET_EXPIRED");
      return readValue(note);
    });
  }

  put(metadata: SecretMetadata, value: SecretValue, previous: SecretMetadata | null) {
    return this.run(async () => {
      const { name, id, scope } = metadata;
      if (!previous && this.named(scope, name)) fail("SECRET_CONFLICT");
      const note = previous ? await this.current(previous) : undefined;
      const folderId = (await this.target())?.id ?? null;
      const itemId = await this.bw.save(metadata, value, folderId, note);
      if (previous) {
        this.db.run("UPDATE secrets SET metadata = ? WHERE id = ?", [JSON.stringify(metadata), id]);
      } else {
        this.db.run("INSERT INTO secrets VALUES (?, ?, ?, ?, ?)", [id, namespace(scope), name, JSON.stringify(metadata), itemId]);
      }
    });
  }

  delete(metadata: SecretMetadata) {
    return this.run(async () => {
      await this.bw.delete(await this.current(metadata));
      this.db.run("DELETE FROM secrets WHERE id = ?", [metadata.id]);
    });
  }
}
