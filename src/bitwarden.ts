import { execFile } from "node:child_process";
import { constants } from "node:fs";
import { open } from "node:fs/promises";
import { isAbsolute } from "node:path";
import { SecretError, type SecretMetadata, type SecretValue } from "@windline/sdk";
import { canonicalBase64ByteLength, decode, fail } from "./contract";

export interface Config {
  binary?: string;
  sessionFile?: string;
  timeoutMs?: number;
  folderId?: string;
}

export type Folder = { id: string; name: string };
export const DEFAULT_TIMEOUT_MS = 30000;
export const MAX_SESSION_FILE_BYTES = 4096;
type Field = { type: number; name: string; value: string };
type Note = {
  id: string;
  type: 2;
  secureNote: { type: 0 };
  folderId?: string | null;
  name: string;
  notes: string;
  fields: Field[];
};

const marker = "windline@1";
const unavailable = () => fail("SECRET_BACKEND_UNAVAILABLE");
export const validId = (id: unknown): id is string => typeof id === "string" && /^[a-zA-Z0-9][a-zA-Z0-9_-]*$/.test(id);
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

// Keep ordinary keys readable in the Notes box. For binary, whitespace-sensitive
// or long values, split base64 across the same item's note and hidden fields.
// Leave room for Bitwarden's encryption overhead in each field.
function encode(metadata: SecretMetadata, value: SecretValue) {
  const plain = typeof value === "string" && value.length > 0 && value.trim() === value &&
    !/[\r\0]/.test(value) && Buffer.byteLength(value) <= 6000;
  const data = plain ? value : Buffer.from(JSON.stringify(value)).toString("base64");
  const tag = [metadata.id, metadata.version, plain ? "text" : "base64", data.length].join(":");
  const fields: Field[] = [{ type: 0, name: marker, value: tag }];
  for (let i = 6000; i < data.length; i += 3000) {
    fields.push({ type: 1, name: marker + "." + fields.length, value: data.slice(i, i + 3000) });
  }
  return { notes: data.slice(0, 6000), fields };
}

function checkNote(raw: unknown, metadata: SecretMetadata, itemId?: string): Note {
  const item = raw as Partial<Note> & { organizationId?: unknown; deletedDate?: unknown };
  if (!validId(item?.id) || (itemId && item.id !== itemId) || item.type !== 2 || item.secureNote?.type !== 0 ||
      item.organizationId || item.deletedDate || typeof item.notes !== "string" ||
      !Array.isArray(item.fields) || item.fields[0]?.name !== marker || item.fields[0].type !== 0 ||
      typeof item.fields[0].value !== "string") return unavailable();
  const [id, version, format, size, ...extra] = item.fields[0].value.split(":");
  if (id !== metadata.id || version !== String(metadata.version) || extra.length ||
      (format !== "text" && format !== "base64")) return unavailable();
  let length = item.notes.length;
  for (let i = 1; i < item.fields.length; i++) {
    const field = item.fields[i];
    if (format !== "base64" || field?.name !== marker + "." + i || field.type !== 1 ||
        typeof field.value !== "string" || !field.value) return unavailable();
    length += field.value.length;
  }
  if (String(length) !== size || (format === "text" && Buffer.byteLength(item.notes) > 6000)) return unavailable();
  return item as Note;
}

export function readValue(note: Note): SecretValue {
  if (note.fields[0].value.split(":")[2] === "text") return note.notes;
  let data = note.notes;
  for (let i = 1; i < note.fields.length; i++) data += note.fields[i].value;
  if (canonicalBase64ByteLength(data) < 0) return unavailable();
  try {
    return decode(utf8Decoder.decode(Buffer.from(data, "base64")));
  } catch { return unavailable(); }
}

function sameContent(a: Note, b: Pick<Note, "notes" | "fields">) {
  return a.notes === b.notes && a.fields.length === b.fields.length &&
    a.fields.every((f, i) => f.type === b.fields[i].type && f.value === b.fields[i].value && f.name === b.fields[i].name);
}

async function session(path: string) {
  if (!isAbsolute(path)) return unavailable();
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await file.stat();
    if (!info.isFile() || info.size > MAX_SESSION_FILE_BYTES || (process.platform !== "win32" && (info.mode & 0o077))) return unavailable();
    const key = (await file.readFile("utf8")).trim();
    if (!key || /[\s\0]/.test(key)) return unavailable();
    return key;
  } finally { await file.close(); }
}

export class Bitwarden {
  private folderId?: string;

  constructor(readonly config: Config) {
    this.folderId = config.folderId;
  }

  setFolderId(folderId?: string) {
    this.folderId = folderId;
  }

  get configuredFolderId() {
    return this.folderId;
  }

  // Never pass a value or session on the command line, and never forward
  // subprocess errors, stdout or stderr to Windline's hooks or diagnostics.
  private async command(args: string[], body?: object): Promise<unknown> {
    const env = this.config.sessionFile
      ? { ...process.env, BW_SESSION: await session(this.config.sessionFile) }
      : process.env;
    return new Promise((resolve, reject) => {
      const failed = () => reject(new SecretError("SECRET_BACKEND_UNAVAILABLE", "Bitwarden CLI unavailable"));
      const child = execFile(this.config.binary ?? "bw", [...args, "--nointeraction"], {
        env, timeout: this.config.timeoutMs ?? DEFAULT_TIMEOUT_MS, killSignal: "SIGKILL", maxBuffer: 4 * 1024 * 1024,
      }, (error, stdout) => {
        if (error) return failed();
        try { resolve(args[0] === "delete" ? undefined : JSON.parse(stdout)); }
        catch { failed(); }
      });
      child.stdin?.on("error", failed);
      child.stdin?.end(body ? Buffer.from(JSON.stringify(body)).toString("base64") + "\n" : undefined);
    });
  }

  async status() {
    const result = await this.command(["status"]) as { status?: unknown };
    if (typeof result?.status !== "string" || !["locked", "unlocked", "unauthenticated"].includes(result.status)) return unavailable();
    return result.status;
  }

  async folders(): Promise<Folder[]> {
    const folders = await this.command(["list", "folders"]);
    if (!Array.isArray(folders)) return unavailable();
    return folders.filter(f => f?.id != null && f.id !== "").map(({ id, name }) => {
      if (!validId(id) || typeof name !== "string") return unavailable();
      return { id, name };
    });
  }

  async folder(selector: string, byId = false): Promise<Folder> {
    const folders = await this.folders();
    const exact = folders.find(f => f.id === selector);
    if (exact) return exact;
    const matches = byId ? [] : folders.filter(f => f.name === selector);
    if (matches.length > 1) fail("SECRET_AMBIGUOUS");
    if (!matches.length) fail("SECRET_NOT_FOUND");
    return matches[0];
  }

  async get(itemId: string, metadata: SecretMetadata) {
    if (!validId(itemId)) return unavailable();
    return checkNote(await this.command(["get", "item", itemId]), metadata, itemId);
  }

  async save(metadata: SecretMetadata, value: SecretValue, folderId: string | null, previous?: Note) {
    const body = {
      ...previous, type: 2, secureNote: { type: 0 }, folderId,
      name: "Windline · " + Array.from(metadata.name).slice(0, 120).join("") + " · " + metadata.id.slice(0, 8),
      ...encode(metadata, value),
    };
    const args = previous ? ["edit", "item", previous.id] : ["create", "item"];
    const note = checkNote(await this.command(args, body), metadata, previous?.id);
    if ((note.folderId ?? null) !== folderId || !sameContent(note, body)) return unavailable();
    return note.id;
  }

  async move(note: Note, metadata: SecretMetadata, folderId: string | null) {
    if ((note.folderId ?? null) === folderId) return;
    const result = await this.command(["edit", "item", note.id], { ...note, folderId });
    const moved = checkNote(result, metadata, note.id);
    if ((moved.folderId ?? null) !== folderId || !sameContent(moved, note)) unavailable();
  }

  async delete(note: Note) {
    await this.command(["delete", "item", note.id]);
  }
}
