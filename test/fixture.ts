import { chmod, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

// A real subprocess with a private test vault. It cannot reach the user's bw.
export async function vault(home: string) {
  const binary = join(home, "bw-test");
  await writeFile(binary, "#!" + process.execPath + "\n" + await readFile(join(import.meta.dir, "fake-bw.js"), "utf8"));
  await chmod(binary, 0o700);
  const file = join(home, "vault.json");
  const save = (data: unknown) => writeFile(file, JSON.stringify(data));
  const load = () => Bun.file(file).json();
  await save({
    folders: [{ id: null, name: "No Folder" }, { id: "a", name: "Test Folder" },
      { id: "b", name: "Duplicate" }, { id: "c", name: "Duplicate" }],
    items: [{ id: "foreign", name: "Windline", type: 2, notes: "private" }], calls: [],
  });
  return { binary, load, save };
}
