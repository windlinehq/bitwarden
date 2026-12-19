import type { ConfigDetails, ConfigExtension, ConfigInvocation, ConfigOption, ConfigQuery } from "@windline/sdk";
import type { Store } from "./store";

const noFolder = { value: null, label: "No folder" } as const;

export function createConfigExtension(store: Store): ConfigExtension {
  async function describe({ values }: ConfigQuery): Promise<ConfigDetails> {
    const selected = typeof values.folderId === "string" ? values.folderId : undefined;
    try {
      const { folders } = await store.folderOptions();
      const options: ConfigOption[] = [noFolder];
      const unavailable = selected !== undefined && !folders.some(folder => folder.id === selected);
      if (unavailable) {
        options.push({
          value: selected,
          label: "Unavailable folder",
          description: "This configured folder is no longer present in the vault.",
          disabled: true,
        });
      }
      options.push(...folders.map(({ id, name }) => ({ value: id, label: name, description: id })));
      return {
        options: { "vault-folders": options },
        actions: [{
          id: "move-notes",
          title: "Move existing notes",
          description: "Move all indexed Windline Secure Notes to the selected folder.",
          group: "Vault folder",
          ...(unavailable && { disabled: true }),
          confirmation: "Move every Secure Note managed by this Windline installation?",
        }],
      };
    } catch {
      const options: ConfigOption[] = selected ? [noFolder, {
        value: selected,
        label: "Unavailable folder",
        description: "The Bitwarden vault could not be checked.",
        disabled: true,
      }] : [noFolder];
      return {
        options: { "vault-folders": options },
        actions: [{
          id: "move-notes",
          title: "Move existing notes",
          description: "Move all indexed Windline Secure Notes to the selected folder.",
          group: "Vault folder",
          disabled: true,
        }],
        displays: [{
          title: "Vault folders unavailable",
          text: "Check the Bitwarden CLI session and refresh to load folders.",
          group: "Vault folder",
          tone: "warning",
        }],
      };
    }
  }

  async function action({ id, input, values }: ConfigInvocation): Promise<void> {
    if (id !== "move-notes" || Object.keys(input).length > 0) {
      throw new Error("Unsupported Bitwarden configuration action.");
    }
    const folderId = typeof values.folderId === "string" ? values.folderId : null;
    await store.moveToFolder(folderId);
  }

  return { describe, action };
}
