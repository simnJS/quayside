// Fichiers du CDN : corbeille et jetons d'API (mêmes signatures que les server actions de la version Next)
import { call } from "@/lib/api";
import type { ActionResult } from "@/lib/types";

export const cdnDelete = (id: string) => call<ActionResult>("cdnDelete", id);
export const cdnRestore = (id: string) => call<ActionResult>("cdnRestore", id);
export const cdnPurge = (id: string) => call<ActionResult>("cdnPurge", id);
/** Nouveau jeton d'API : renvoyé une seule fois (seule son empreinte est stockée). */
export const cdnTokenCreate = (label: string) => call<string>("cdnTokenCreate", label);
export const cdnTokenRevoke = (hash: string) => call<ActionResult>("cdnTokenRevoke", hash);
// Dossiers : rangement seulement, les liens publics ne changent jamais
export const cdnFolderCreate = (name: string, parent: string | null) => call<ActionResult>("cdnFolderCreate", name, parent);
export const cdnFolderRename = (id: string, name: string) => call<ActionResult>("cdnFolderRename", id, name);
export const cdnFolderMove = (id: string, parent: string | null) => call<ActionResult>("cdnFolderMove", id, parent);
export const cdnFolderDelete = (id: string) => call<ActionResult>("cdnFolderDelete", id);
export const cdnFileMove = (ids: string[], folder: string | null) => call<ActionResult>("cdnFileMove", ids, folder);
export const cdnFileRename = (id: string, name: string) => call<ActionResult>("cdnFileRename", id, name);
