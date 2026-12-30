// Accès aux données du webmail : chaque écran = une seule requête JMAP (méthodes chaînées par références arrière)
import { MAIL, QUOTA, SUBMISSION, CORE, pick, request, type Address, type Email, type Identity, type Mailbox, type Role, type Session } from "@/lib/jmap";
import { mailMessages } from "./i18n";

export const LIST_PROPS = ["id", "threadId", "mailboxIds", "keywords", "from", "to", "subject", "receivedAt", "preview", "hasAttachment", "size"];
const FULL_PROPS = [...LIST_PROPS, "cc", "bcc", "replyTo", "sentAt", "messageId", "inReplyTo", "references", "textBody", "htmlBody", "attachments", "bodyValues"];
const MAILBOX_PROPS = ["id", "name", "parentId", "role", "sortOrder", "totalEmails", "unreadEmails", "totalThreads", "unreadThreads", "myRights"];
export const PAGE = 50;

/** Dossiers de plusieurs comptes en une seule requête (un appel Mailbox/get par compte, 16 au plus) */
export async function loadAllMailboxes(s: Session, accountIds: string[]): Promise<Record<string, Mailbox[]>> {
  const out: Record<string, Mailbox[]> = {};
  for (let i = 0; i < accountIds.length; i += 16) {
    const chunk = accountIds.slice(i, i + 16);
    const r = await request(s, chunk.map((accountId, j) => ["Mailbox/get", { accountId, properties: MAILBOX_PROPS }, `m${j}`]));
    chunk.forEach((id, j) => (out[id] = pick<{ list: Mailbox[] }>(r, `m${j}`).list));
  }
  return out;
}

export type ListPage = { ids: string[]; total: number; emails: Email[]; threadSizes: Record<string, number> };

export type ListQuery = { mailboxId: string | null; text: string; unread: boolean; flagged: boolean };

function filterOf(q: ListQuery) {
  const conds: Record<string, unknown>[] = [];
  if (q.mailboxId) conds.push({ inMailbox: q.mailboxId });
  if (q.text.trim()) conds.push({ text: q.text.trim() });
  if (q.unread) conds.push({ notKeyword: "$seen" });
  if (q.flagged) conds.push({ hasKeyword: "$flagged" });
  if (conds.length === 0) return null;
  return conds.length === 1 ? conds[0] : { operator: "AND", conditions: conds };
}

/** Liste repliée par conversation (un message par fil, le plus récent) + taille de chaque fil */
export async function loadList(s: Session, accountId: string, q: ListQuery, position = 0): Promise<ListPage> {
  const r = await request(s, [
    ["Email/query", {
      accountId,
      filter: filterOf(q),
      sort: [{ property: "receivedAt", isAscending: false }],
      collapseThreads: true,
      position,
      limit: PAGE,
      calculateTotal: true,
    }, "q"],
    ["Email/get", { accountId, "#ids": { resultOf: "q", name: "Email/query", path: "/ids" }, properties: LIST_PROPS }, "g"],
    ["Thread/get", { accountId, "#ids": { resultOf: "g", name: "Email/get", path: "/list/*/threadId" } }, "t"],
  ]);
  const query = pick<{ ids: string[]; total?: number }>(r, "q");
  const emails = pick<{ list: Email[] }>(r, "g").list;
  const threads = pick<{ list: { id: string; emailIds: string[] }[] }>(r, "t").list;
  const byId = new Map(emails.map((e) => [e.id, e]));
  return {
    ids: query.ids,
    total: query.total ?? query.ids.length,
    emails: query.ids.map((id) => byId.get(id)).filter((e): e is Email => !!e),
    threadSizes: Object.fromEntries(threads.map((t) => [t.id, t.emailIds.length])),
  };
}

/** Conversation complète, du plus ancien au plus récent, corps inclus (1 Mo par partie au plus) */
export async function loadThread(s: Session, accountId: string, threadId: string): Promise<Email[]> {
  const r = await request(s, [
    ["Thread/get", { accountId, ids: [threadId] }, "t"],
    ["Email/get", {
      accountId,
      "#ids": { resultOf: "t", name: "Thread/get", path: "/list/*/emailIds" },
      properties: FULL_PROPS,
      fetchTextBodyValues: true,
      fetchHTMLBodyValues: true,
      maxBodyValueBytes: 1_000_000,
    }, "g"],
  ]);
  return pick<{ list: Email[] }>(r, "g").list.sort((a, b) => a.receivedAt.localeCompare(b.receivedAt));
}

/** Messages des conversations données (pour agir sur tout le fil) */
export async function threadMembers(s: Session, accountId: string, threadIds: string[]): Promise<Pick<Email, "id" | "mailboxIds" | "keywords" | "threadId">[]> {
  if (threadIds.length === 0) return [];
  const r = await request(s, [
    ["Thread/get", { accountId, ids: threadIds }, "t"],
    ["Email/get", { accountId, "#ids": { resultOf: "t", name: "Thread/get", path: "/list/*/emailIds" }, properties: ["id", "mailboxIds", "keywords", "threadId"] }, "g"],
  ]);
  return pick<{ list: Pick<Email, "id" | "mailboxIds" | "keywords" | "threadId">[] }>(r, "g").list;
}

async function setEmails(s: Session, accountId: string, update: Record<string, Record<string, unknown>>, destroy: string[] = []) {
  if (Object.keys(update).length === 0 && destroy.length === 0) return;
  const r = await request(s, [["Email/set", { accountId, update, destroy }, "s"]]);
  const res = pick<{ notUpdated?: Record<string, { description?: string }>; notDestroyed?: Record<string, { description?: string }> }>(r, "s");
  const fail = Object.values(res.notUpdated ?? {})[0] ?? Object.values(res.notDestroyed ?? {})[0];
  if (fail) throw new Error(fail.description ?? mailMessages().errors.changeRefused);
}

export function setKeyword(s: Session, accountId: string, ids: string[], keyword: string, on: boolean) {
  return setEmails(s, accountId, Object.fromEntries(ids.map((id) => [id, { [`keywords/${keyword}`]: on ? true : null }])));
}

/** Déplace : retire de `from` (ou de tous les dossiers si null) et ajoute à `to` */
export function moveEmails(
  s: Session,
  accountId: string,
  emails: Pick<Email, "id" | "mailboxIds">[],
  from: string | null,
  to: string,
  extra: Record<string, unknown> = {},
) {
  const update: Record<string, Record<string, unknown>> = {};
  for (const e of emails) {
    const patch: Record<string, unknown> = { ...extra };
    if (from) {
      if (!e.mailboxIds[from]) continue;
      patch[`mailboxIds/${from}`] = null;
      patch[`mailboxIds/${to}`] = true;
    } else {
      patch.mailboxIds = { [to]: true };
    }
    update[e.id] = patch;
  }
  return setEmails(s, accountId, update);
}

export function destroyEmails(s: Session, accountId: string, ids: string[]) {
  return setEmails(s, accountId, {}, ids);
}

/** Dossier d'un rôle (créé s'il manque, ex. Archives) */
export async function ensureMailbox(s: Session, accountId: string, boxes: Mailbox[], role: NonNullable<Role>, name: string): Promise<string> {
  const found = boxes.find((m) => m.role === role);
  if (found) return found.id;
  const r = await request(s, [["Mailbox/set", { accountId, create: { n: { name, role, parentId: null } } }, "c"]]);
  const created = pick<{ created?: Record<string, { id: string }>; notCreated?: Record<string, { description?: string }> }>(r, "c");
  if (created.created?.n) return created.created.n.id;
  // Rôle refusé par le serveur : dossier simple du même nom
  const plain = await request(s, [["Mailbox/set", { accountId, create: { n: { name, parentId: null } } }, "c"]]);
  const p = pick<{ created?: Record<string, { id: string }> }>(plain, "c");
  if (!p.created?.n) throw new Error(Object.values(created.notCreated ?? {})[0]?.description ?? mailMessages().errors.folderCreateRefused);
  return p.created.n.id;
}

export async function createMailbox(s: Session, accountId: string, name: string, parentId: string | null) {
  const r = await request(s, [["Mailbox/set", { accountId, create: { n: { name, parentId } } }, "c"]]);
  const res = pick<{ created?: Record<string, { id: string }>; notCreated?: Record<string, { description?: string }> }>(r, "c");
  if (!res.created?.n) throw new Error(Object.values(res.notCreated ?? {})[0]?.description ?? mailMessages().errors.createRefused);
  return res.created.n.id;
}

export async function renameMailbox(s: Session, accountId: string, id: string, name: string) {
  const r = await request(s, [["Mailbox/set", { accountId, update: { [id]: { name } } }, "u"]]);
  const res = pick<{ notUpdated?: Record<string, { description?: string }> }>(r, "u");
  const fail = Object.values(res.notUpdated ?? {})[0];
  if (fail) throw new Error(fail.description ?? mailMessages().errors.renameRefused);
}

export async function deleteMailbox(s: Session, accountId: string, id: string) {
  const r = await request(s, [["Mailbox/set", { accountId, destroy: [id], onDestroyRemoveEmails: false }, "d"]]);
  const res = pick<{ notDestroyed?: Record<string, { type?: string; description?: string }> }>(r, "d");
  const fail = Object.values(res.notDestroyed ?? {})[0];
  if (fail) throw new Error(fail.type === "mailboxHasEmail" ? mailMessages().errors.folderNotEmpty : fail.description ?? mailMessages().errors.deleteRefused);
}

export async function loadIdentities(s: Session, accountId: string): Promise<Identity[]> {
  const r = await request(s, [["Identity/get", { accountId }, "i"]], [CORE, MAIL, SUBMISSION]);
  return pick<{ list: Identity[] }>(r, "i").list;
}

export async function saveSignature(s: Session, accountId: string, identityId: string, textSignature: string) {
  const r = await request(s, [["Identity/set", { accountId, update: { [identityId]: { textSignature } } }, "u"]], [CORE, MAIL, SUBMISSION]);
  const res = pick<{ notUpdated?: Record<string, { description?: string }> }>(r, "u");
  const fail = Object.values(res.notUpdated ?? {})[0];
  if (fail) throw new Error(fail.description ?? mailMessages().errors.signatureRefused);
}

export type Quota = { used: number; hardLimit: number; name: string };

export async function loadQuota(s: Session, accountId: string): Promise<Quota | null> {
  if (!s.accounts[accountId]?.accountCapabilities[QUOTA]) return null;
  const r = await request(s, [["Quota/get", { accountId }, "q"]], [CORE, MAIL, QUOTA]);
  const list = pick<{ list: { used: number; hardLimit: number; name: string; resourceType: string }[] }>(r, "q").list;
  return list.find((q) => q.resourceType === "octets") ?? null;
}

export type Attachment = { blobId: string; name: string; type: string; size: number };

export type Draft = {
  accountId: string;
  identityId: string;
  from: Address;
  to: Address[];
  cc: Address[];
  bcc: Address[];
  subject: string;
  body: string;
  attachments: Attachment[];
  inReplyTo: string[] | null;
  references: string[] | null;
  /** Message auquel on répond (mot-clé $answered après envoi) */
  replyOf: string | null;
  /** Brouillon enregistré à remplacer */
  draftId: string | null;
};

/** Message JMAP du brouillon ; les champs vides sont omis (Stalwart refuse `null` à la création) */
function emailFromDraft(d: Draft, draftsId: string) {
  const email: Record<string, unknown> = {
    mailboxIds: { [draftsId]: true },
    keywords: { $draft: true, $seen: true },
    from: [d.from],
    subject: d.subject,
    bodyValues: { b: { value: d.body } },
    textBody: [{ partId: "b", type: "text/plain" }],
  };
  if (d.to.length) email.to = d.to;
  if (d.cc.length) email.cc = d.cc;
  if (d.bcc.length) email.bcc = d.bcc;
  if (d.inReplyTo?.length) email.inReplyTo = d.inReplyTo;
  if (d.references?.length) email.references = d.references;
  if (d.attachments.length) email.attachments = d.attachments.map((a) => ({ blobId: a.blobId, name: a.name, type: a.type, disposition: "attachment" }));
  return email;
}

/** Enregistre le brouillon (un message JMAP est immuable : nouveau message, l'ancien est supprimé) */
export async function saveDraft(s: Session, d: Draft, draftsId: string): Promise<string> {
  const r = await request(s, [["Email/set", { accountId: d.accountId, create: { d: emailFromDraft(d, draftsId) }, destroy: d.draftId ? [d.draftId] : [] }, "s"]]);
  const res = pick<{ created?: Record<string, { id: string }>; notCreated?: Record<string, { description?: string }> }>(r, "s");
  if (!res.created?.d) throw new Error(Object.values(res.notCreated ?? {})[0]?.description ?? mailMessages().errors.draftRefused);
  return res.created.d.id;
}

/** Envoi : message créé dans Brouillons, soumis, puis rangé dans Envoyés ; l'ancien brouillon disparaît */
export async function sendDraft(s: Session, d: Draft, draftsId: string, sentId: string) {
  const calls: [string, Record<string, unknown>, string][] = [
    ["Email/set", { accountId: d.accountId, create: { d: emailFromDraft(d, draftsId) }, destroy: d.draftId ? [d.draftId] : [] }, "e"],
    ["EmailSubmission/set", {
      accountId: d.accountId,
      create: { s: { identityId: d.identityId, emailId: "#d" } },
      onSuccessUpdateEmail: { "#s": { [`mailboxIds/${draftsId}`]: null, [`mailboxIds/${sentId}`]: true, "keywords/$draft": null } },
    }, "s"],
  ];
  if (d.replyOf) calls.push(["Email/set", { accountId: d.accountId, update: { [d.replyOf]: { "keywords/$answered": true } } }, "a"]);
  const r = await request(s, calls, [CORE, MAIL, SUBMISSION]);
  const created = pick<{ created?: Record<string, unknown>; notCreated?: Record<string, { description?: string; type?: string }> }>(r, "e");
  if (!created.created?.d) throw new Error(Object.values(created.notCreated ?? {})[0]?.description ?? mailMessages().errors.messageRefused);
  const sub = pick<{ created?: Record<string, unknown>; notCreated?: Record<string, { description?: string; type?: string }> }>(r, "s");
  if (!sub.created?.s) {
    const err = Object.values(sub.notCreated ?? {})[0];
    throw new Error(err?.type === "forbiddenFrom" ? mailMessages().errors.forbiddenFrom : err?.description ?? mailMessages().errors.sendRefused);
  }
}
