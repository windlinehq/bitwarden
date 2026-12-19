const file = import.meta.dir + "/vault.json";
const vault = await Bun.file(file).json();
if (vault.sessionRequired && process.env.BW_SESSION !== vault.sessionRequired) process.exit(1);
const args = process.argv.slice(2);
if (args.pop() !== "--nointeraction") process.exit(1);
const [action, object, id] = args;
vault.calls.push(args);
const save = () => Bun.write(file, JSON.stringify(vault));
await save();
if (vault.mode === "fail" || (vault.failEdit && action === "edit" && id === vault.failEdit)) {
  console.error("sensitive-xyz");
  process.exit(1);
}
if (vault.mode === "malformed") {
  console.log("sensitive-xyz");
  process.exit(0);
}
if (vault.mode === "timeout") await Bun.sleep(5000);
const respond = value => console.log(JSON.stringify(value));
if (action === "status") {
  respond({ status: "unlocked", userEmail: "private" });
} else if (action === "list" && object === "folders") {
  respond(vault.folders);
} else if (object === "item") {
  const index = vault.items.findIndex(item => item.id === id);
  if (action !== "create" && index < 0) process.exit(1);
  if (action === "get") {
    respond(vault.items[index]);
  } else if (action === "delete") {
    vault.items.splice(index, 1);
    await save();
    console.log("Deleted");
  } else if (["create", "edit"].includes(action)) {
    const input = JSON.parse(Buffer.from(await Bun.stdin.text(), "base64").toString());
    if (args.length !== (action === "create" ? 2 : 3) || input.type !== 2 || input.secureNote.type !== 0 ||
        Buffer.byteLength(input.notes) > 7000 || input.fields.some(f => Buffer.byteLength(f.value) > 3500)) process.exit(1);
    const item = { ...input, id: id ?? crypto.randomUUID() };
    if (index < 0) vault.items.push(item);
    else vault.items[index] = item;
    await save();
    respond(item);
  } else process.exit(1);
} else process.exit(1);
