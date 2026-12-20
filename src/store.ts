import { Database, type Statement } from "bun:sqlite";
import { chmodSync, closeSync, constants, lstatSync, mkdirSync, openSync } from "node:fs";
import { join } from "node:path";
import { SecretError, type SecretMetadata, type SecretScope, type SecretValue } from "@windline/sdk";
import { Bitwarden, readValue, type Config } from "./bitwarden";
import { fail, namespace } from "./contract";

type Row = { metadata: string; itemId: string };
const unavailable = () => fail("SECRET_BACKEND_UNAVAILABLE");

/** Computes an exclusive UTF-8 B-tree upper bound for `prefix`, or null if fallback filtering is needed. */
function prefixUpperBound(prefix: string): string | null {
  const last = prefix.charCodeAt(prefix.length - 1);
  if (last < 0xd7ff || (last >= 0xe000 && last < 0xffff)) {
    return prefix.slice(0, -1) + String.fromCharCode(last + 1);
  }
  return null;
}

export class Store {
  private readonly db: Database;
  private readonly readDb: Database;
  private readonly bw: Bitwarden;

  // Prepared statements on the read-only connection
  private readonly readCountStmt: Statement<{ n: number }, []>;
  private readonly readRowByIdStmt: Statement<Row, [string]>;
  private readonly readRowByScopeNameStmt: Statement<Row, [string, string]>;
  private readonly readAllRowsStmt: Statement<Row, []>;
  private readonly readListByScopeStmt: Statement<{ metadata: string }, [string]>;
  private readonly readListByScopeRangeStmt: Statement<{ metadata: string }, [string, string, string]>;
  private readonly readListByScopeFromStmt: Statement<{ metadata: string }, [string, string]>;

  // Prepared statements on the read-write connection
  private readonly rowByIdStmt: Statement<Row, [string]>;
  private readonly rowByScopeNameStmt: Statement<Row, [string, string]>;
  private readonly updateMetadataStmt: Statement<unknown, [string, string]>;
  private readonly insertSecretStmt: Statement<unknown, [string, string, string, string, string]>;
  private readonly deleteSecretStmt: Statement<unknown, [string]>;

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
      DROP TABLE IF EXISTS settings;
      CREATE TABLE IF NOT EXISTS secrets (
        id TEXT PRIMARY KEY, scope TEXT NOT NULL, name TEXT NOT NULL,
        metadata TEXT NOT NULL, itemId TEXT NOT NULL UNIQUE, UNIQUE(scope, name)
      );
    `);

    this.readDb = new Database(path, { readonly: true, strict: true });
    this.readDb.exec("PRAGMA busy_timeout = 5000;");

    this.readCountStmt = this.readDb.query<{ n: number }, []>("SELECT count(*) AS n FROM secrets");
    this.readRowByIdStmt = this.readDb.query<Row, [string]>("SELECT metadata, itemId FROM secrets WHERE id = ?");
    this.readRowByScopeNameStmt = this.readDb.query<Row, [string, string]>(
      "SELECT metadata, itemId FROM secrets WHERE scope = ? AND name = ?"
    );
    this.readAllRowsStmt = this.readDb.query<Row, []>("SELECT metadata, itemId FROM secrets");
    this.readListByScopeStmt = this.readDb.query<{ metadata: string }, [string]>(
      "SELECT metadata FROM secrets WHERE scope = ? ORDER BY name"
    );
    this.readListByScopeRangeStmt = this.readDb.query<{ metadata: string }, [string, string, string]>(
      "SELECT metadata FROM secrets WHERE scope = ? AND name >= ? AND name < ? ORDER BY name"
    );
    this.readListByScopeFromStmt = this.readDb.query<{ metadata: string }, [string, string]>(
      "SELECT metadata FROM secrets WHERE scope = ? AND name >= ? ORDER BY name"
    );

    this.rowByIdStmt = this.db.query<Row, [string]>("SELECT metadata, itemId FROM secrets WHERE id = ?");
    this.rowByScopeNameStmt = this.db.query<Row, [string, string]>(
      "SELECT metadata, itemId FROM secrets WHERE scope = ? AND name = ?"
    );
    this.updateMetadataStmt = this.db.query<unknown, [string, string]>("UPDATE secrets SET metadata = ? WHERE id = ?");
    this.insertSecretStmt = this.db.query<unknown, [string, string, string, string, string]>(
      "INSERT INTO secrets VALUES (?, ?, ?, ?, ?)"
    );
    this.deleteSecretStmt = this.db.query<unknown, [string]>("DELETE FROM secrets WHERE id = ?");
  }

  async close() {
    this.closed = true;
    await this.tail;
    this.readDb.close();
    this.db.close();
  }

  // Serialize bw CLI subprocesses without holding a SQLite write transaction.
  private queue<T>(work: () => T | Promise<T>): Promise<T> {
    if (this.closed) return Promise.reject(new SecretError("SECRET_BACKEND_UNAVAILABLE", "Store closed"));
    const task = this.tail.then(async () => {
      try {
        return await work();
      } catch (error) {
        if (error instanceof SecretError) throw error;
        return unavailable();
      }
    });
    this.tail = task.then(() => {}, () => {});
    return task;
  }

  // Serialize bw write mutations with a SQLite BEGIN IMMEDIATE transaction.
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

  setFolderId(folderId?: string) {
    this.bw.setFolderId(folderId);
  }

  folderOptions() {
    return this.queue(async () => ({ folders: await this.bw.folders(), selected: this.bw.configuredFolderId ?? null }));
  }

  private async target() {
    const id = this.bw.configuredFolderId;
    return id ? this.bw.folder(id, true) : null;
  }

  async count(): Promise<number> {
    if (this.closed) throw new SecretError("SECRET_BACKEND_UNAVAILABLE", "Store closed");
    try {
      return this.readCountStmt.get()!.n;
    } catch (error) {
      if (error instanceof SecretError) throw error;
      return unavailable();
    }
  }

  status() {
    return this.queue(async () => {
      const status = await this.bw.status();
      const count = this.readCountStmt.get()!.n;
      return { status, count, ...(status === "unlocked" && { folder: await this.target() }) };
    });
  }

  folders() {
    return this.queue(() => this.bw.folders());
  }

  resolveFolder(selector: string) {
    return this.queue(async () => selector === "--none" ? null : (await this.bw.folder(selector)).id);
  }

  moveToFolder(folderId: string | null) {
    return this.queue(async () => {
      // Recheck the dynamic destination at action time. Folder lists can change
      // between describe() and the action, and drafts are untrusted.
      const folder = folderId === null ? null : await this.bw.folder(folderId, true);
      const rows = this.readAllRowsStmt.all();
      // Bitwarden cannot move a batch atomically. Moves are idempotent, so a
      // retry after interruption skips notes already in the destination.
      for (const row of rows) {
        const metadata: SecretMetadata = JSON.parse(row.metadata);
        const note = await this.bw.get(row.itemId, metadata);
        await this.bw.move(note, metadata, folderId);
      }
      return { folder, count: rows.length };
    });
  }

  private row(id: string) {
    return this.rowByIdStmt.get(id);
  }

  private named(scope: SecretScope, name: string) {
    return this.rowByScopeNameStmt.get(namespace(scope), name);
  }

  async find(selector: { id: string } | { name: string; scope: SecretScope }): Promise<SecretMetadata | null> {
    if (this.closed) throw new SecretError("SECRET_BACKEND_UNAVAILABLE", "Store closed");
    try {
      const row = "id" in selector
        ? this.readRowByIdStmt.get(selector.id)
        : this.readRowByScopeNameStmt.get(namespace(selector.scope), selector.name);
      return row ? JSON.parse(row.metadata) : null;
    } catch (error) {
      if (error instanceof SecretError) throw error;
      return unavailable();
    }
  }

  async list(scope: SecretScope, prefix?: string): Promise<SecretMetadata[]> {
    if (this.closed) throw new SecretError("SECRET_BACKEND_UNAVAILABLE", "Store closed");
    try {
      const ns = namespace(scope);
      if (!prefix) {
        return this.readListByScopeStmt.all(ns).map(row => JSON.parse(row.metadata));
      }
      const upper = prefixUpperBound(prefix);
      if (upper !== null) {
        return this.readListByScopeRangeStmt.all(ns, prefix, upper).map(row => JSON.parse(row.metadata));
      }
      const results: SecretMetadata[] = [];
      for (const row of this.readListByScopeFromStmt.all(ns, prefix)) {
        const meta: SecretMetadata = JSON.parse(row.metadata);
        if (meta.name.startsWith(prefix)) results.push(meta);
      }
      return results;
    } catch (error) {
      if (error instanceof SecretError) throw error;
      return unavailable();
    }
  }

  private current(metadata: SecretMetadata) {
    const row = this.row(metadata.id);
    if (!row || JSON.parse(row.metadata).version !== metadata.version) fail("SECRET_CONFLICT");
    return this.bw.get(row.itemId, metadata);
  }

  get(metadata: SecretMetadata) {
    return this.queue(async () => {
      const expired = () => metadata.expiresAt && Date.parse(metadata.expiresAt) <= Date.now();
      if (expired()) fail("SECRET_EXPIRED");
      const row = this.readRowByIdStmt.get(metadata.id);
      if (!row || JSON.parse(row.metadata).version !== metadata.version) fail("SECRET_CONFLICT");
      let note;
      try {
        note = await this.bw.get(row.itemId, metadata);
      } catch (error) {
        const latest = this.readRowByIdStmt.get(metadata.id);
        if (!latest || JSON.parse(latest.metadata).version !== metadata.version) fail("SECRET_CONFLICT");
        throw error;
      }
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
        this.updateMetadataStmt.run(JSON.stringify(metadata), id);
      } else {
        this.insertSecretStmt.run(id, namespace(scope), name, JSON.stringify(metadata), itemId);
      }
    });
  }

  delete(metadata: SecretMetadata) {
    return this.run(async () => {
      await this.bw.delete(await this.current(metadata));
      this.deleteSecretStmt.run(metadata.id);
    });
  }
}
