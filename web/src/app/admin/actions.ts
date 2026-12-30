// Actions d'administration : mêmes signatures que les server actions de la version Next, exécutées par le
// serveur Rust (`POST /api/action/<nom>`), qui revérifie les droits admin à chaque appel.
import { call, formObject } from "@/lib/api";
import type { ActionResult } from "@/lib/types";

export type { ActionResult };

// --- Accès aux services ----------------------------------------------------------------------------------------
export const grantAction = (_: ActionResult | null, fd: FormData) => call<ActionResult>("grantAction", null, formObject(fd));
export const revokeAction = (discordId: string, app: string) => call<ActionResult>("revokeAction", discordId, app);
export const deleteUserAction = (discordId: string) => call<ActionResult>("deleteUserAction", discordId);
export type NewUser = { username: string; name: string; apps: string[] };
export const userCreateAction = (user: NewUser) => call<ActionResult>("userCreateAction", user);
export const userPasswordAction = (id: string) => call<ActionResult>("userPasswordAction", id);
export const userActiveAction = (id: string, active: boolean) => call<ActionResult>("userActiveAction", id, active);
/** Mode d'accès d'une app : `message` absent = inchangé, vide = aucun message sur la page « fermé » */
export const appModeAction = (slug: string, mode: "private" | "closed", message?: string) =>
  call<ActionResult>("appModeAction", slug, mode, message ?? null);

// --- ID lists --------------------------------------------------------------------------------------------------
export const envListAction = (list: string, action: "add" | "remove", id: string) => call<ActionResult>("envListAction", list, action, id);

// --- Mail ------------------------------------------------------------------------------------------------------
/** Type d'une boîte : perso (une personne s'y connecte), d'équipe (chacun voit et envoie), partagée (chacun voit, sans envoyer) */
export type MailboxKind = "personal" | "team" | "shared";
export type NewMailbox = { address: string; name: string; aliases: string[]; kind: MailboxKind; people: string[] };
/** Verdict d'une adresse : libre, prise (`via` : boîte, alias, sous-adresse `nom+…@`), invalide, domaine inconnu, ou
 *  libre mais encore liée au compte de quelqu'un */
export type MailCheck =
  | { address: string; status: "free" | "invalid" | "unknownDomain" }
  | { address: string; status: "taken"; usedBy: string; via: "box" | "alias" | "plus" }
  | { address: string; status: "linked"; linkedTo: { discordId: string; name: string } };
export const mailCreateAction = (req: NewMailbox) => call<ActionResult>("mailCreateAction", req);
export const mailCheckAction = (addresses: string[]) => call<{ results: MailCheck[] }>("mailCheckAction", addresses);
export const mailDeleteAction = (address: string) => call<ActionResult>("mailDeleteAction", address);
export const mailAccessAction = (address: string, action: "add" | "remove", discordId: string) =>
  call<ActionResult>("mailAccessAction", address, action, discordId);
export const mailAliasAction = (accountId: string, alias: string, action: "add" | "remove") =>
  call<ActionResult>("mailAliasAction", accountId, alias, action);

// --- Stacks ----------------------------------------------------------------------------------------------------
export const stackAction = (stack: string, action: "restart" | "deploy") => call<ActionResult>("stackAction", stack, action);

// --- Connexion obligatoire en un clic -----------------------------------------------------------------------------------
export const discordLockAction = (stack: string, router: string, enabled: boolean, publicPaths: string[] = []) =>
  call<ActionResult>("discordLockAction", stack, router, enabled, publicPaths);
