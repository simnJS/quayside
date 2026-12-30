// Client JMAP minimal du webmail (RFC 8620/8621), via le proxy du hub (/api/mail/*) : le jeton reste côté serveur.
import { mailMessages } from "@/app/mail/i18n";

export type Account = {
  name: string;
  isPersonal: boolean;
  isReadOnly: boolean;
  accountCapabilities: Record<string, unknown>;
};

export type Session = {
  username: string;
  accounts: Record<string, Account>;
  primaryAccounts: Record<string, string>;
  capabilities: Record<string, unknown>;
  apiUrl: string;
  downloadUrl: string;
  uploadUrl: string;
  eventSourceUrl: string;
  state: string;
};

export type Role = "inbox" | "drafts" | "sent" | "trash" | "junk" | "archive" | "important" | "all" | "flagged" | null;

export type Mailbox = {
  id: string;
  name: string;
  parentId: string | null;
  role: Role;
  sortOrder: number;
  totalEmails: number;
  unreadEmails: number;
  totalThreads: number;
  unreadThreads: number;
  myRights?: { mayAddItems?: boolean; mayRemoveItems?: boolean; mayDelete?: boolean; maySubmit?: boolean };
};

export type Address = { name: string | null; email: string };

export type BodyPart = {
  partId: string | null;
  blobId: string | null;
  size: number;
  name: string | null;
  type: string;
  disposition: string | null;
  cid: string | null;
};

export type Email = {
  id: string;
  threadId: string;
  mailboxIds: Record<string, boolean>;
  keywords: Record<string, boolean>;
  from: Address[] | null;
  to: Address[] | null;
  cc?: Address[] | null;
  bcc?: Address[] | null;
  replyTo?: Address[] | null;
  subject: string | null;
  receivedAt: string;
  sentAt?: string | null;
  preview: string;
  hasAttachment: boolean;
  size: number;
  messageId?: string[] | null;
  inReplyTo?: string[] | null;
  references?: string[] | null;
  textBody?: BodyPart[];
  htmlBody?: BodyPart[];
  attachments?: BodyPart[];
  bodyValues?: Record<string, { value: string; isTruncated?: boolean }>;
};

export type Identity = {
  id: string;
  name: string;
  email: string;
  replyTo: Address[] | null;
  textSignature: string;
  htmlSignature: string;
  mayDelete: boolean;
};

export type Invocation = [string, Record<string, unknown>, string];

/** Plus de jeton valide : la page repasse par l'autorisation (sans écran si la session tient) */
export class NeedConnect extends Error {}

export class JmapError extends Error {
  constructor(public type: string, message: string) {
    super(message);
  }
}

export const CORE = "urn:ietf:params:jmap:core";
export const MAIL = "urn:ietf:params:jmap:mail";
export const SUBMISSION = "urn:ietf:params:jmap:submission";
export const QUOTA = "urn:ietf:params:jmap:quota";
export const VACATION = "urn:ietf:params:jmap:vacationresponse";

/** Autorisation du webmail, retour à la page courante (sans l'erreur d'un essai précédent) */
export function connectUrl() {
  const q = new URLSearchParams(location.search);
  q.delete("error");
  const search = q.toString();
  return `/api/mail/connect?next=${encodeURIComponent(location.pathname + (search ? `?${search}` : ""))}`;
}

/** Jeton absent ou refusé : nouvelle autorisation automatique, au plus 2 par minute (si Stalwart refuse aussitôt
 * le jeton obtenu, on s'arrête sur l'écran d'erreur au lieu de boucler) */
export function reconnect() {
  let allowed = true;
  try {
    const now = Date.now();
    const recent = (JSON.parse(sessionStorage.getItem("mail-connect") ?? "[]") as number[]).filter((t) => now - t < 60_000);
    allowed = recent.length < 2;
    if (allowed) sessionStorage.setItem("mail-connect", JSON.stringify([...recent, now]));
  } catch {
    /* stockage indisponible : on tente quand même */
  }
  location.replace(allowed ? connectUrl() : `/mail?error=${encodeURIComponent(mailMessages().errors.connectRefused)}`);
}

async function json<T>(res: Response): Promise<T> {
  if (res.status === 401) {
    const body = await res.json().catch(() => ({}));
    if ((body as { error?: string }).error === "connect") throw new NeedConnect();
    location.href = `/login?next=${encodeURIComponent(location.pathname)}`;
    throw new NeedConnect();
  }
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new JmapError("http", (body as { error?: string }).error ?? mailMessages().errors.http(res.status));
  }
  return res.json() as Promise<T>;
}

export async function getSession(): Promise<Session> {
  return json<Session>(await fetch("/api/mail/session", { credentials: "same-origin", headers: { Accept: "application/json" } }));
}

/** Une requête JMAP (plusieurs méthodes, références arrière possibles) ; une méthode en erreur lève JmapError */
export async function request(session: Session, calls: Invocation[], using: string[] = [CORE, MAIL]): Promise<Invocation[]> {
  let res: Response;
  // Stalwart limite les requêtes simultanées par compte (maxConcurrentRequests) : 429 → nouvel essai, délai croissant
  for (let attempt = 0; ; attempt++) {
    res = await fetch(session.apiUrl, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ using, methodCalls: calls }),
    });
    if (res.status !== 429 || attempt >= 4) break;
    await new Promise((r) => setTimeout(r, 250 * 2 ** attempt));
  }
  const out = await json<{ methodResponses: Invocation[] }>(res);
  const failed = out.methodResponses.find(([name]) => name === "error");
  if (failed) {
    // Une méthode chaînée échoue souvent parce qu'une précédente a refusé un objet : on remonte ce refus, plus parlant
    type Refusal = { description?: string; properties?: string[] };
    const refusal = out.methodResponses
      .flatMap(([, a]) => [a.notCreated, a.notUpdated, a.notDestroyed])
      .flatMap((o) => (o ? Object.values(o as Record<string, Refusal>) : []))[0];
    const detail = refusal ? `${refusal.description ?? mailMessages().errors.refused}${refusal.properties?.length ? ` (${refusal.properties.join(", ")})` : ""}` : null;
    throw new JmapError(String(failed[1].type), detail ?? String(failed[1].description ?? failed[1].type));
  }
  return out.methodResponses;
}

/** Réponse d'une méthode par son identifiant d'appel */
export function pick<T = Record<string, unknown>>(responses: Invocation[], id: string): T {
  const r = responses.find((x) => x[2] === id);
  if (!r) throw new JmapError("missing", mailMessages().errors.missing(id));
  return r[1] as T;
}

export function blobUrl(session: Session, accountId: string, blobId: string, name: string, type: string, inline = false) {
  const url = session.downloadUrl
    .replace("{accountId}", encodeURIComponent(accountId))
    .replace("{blobId}", encodeURIComponent(blobId))
    .replace("{name}", encodeURIComponent(name || mailMessages().errors.file))
    .replace("{type}", encodeURIComponent(type || "application/octet-stream"));
  return inline ? `${url}&inline=1` : url;
}

export type Uploaded = { blobId: string; type: string; size: number };

/** Envoi d'un fichier (XHR pour la progression) */
export function upload(session: Session, accountId: string, file: File, onProgress?: (sent: number) => void): Promise<Uploaded> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", session.uploadUrl.replace("{accountId}", encodeURIComponent(accountId)));
    xhr.setRequestHeader("Content-Type", file.type || "application/octet-stream");
    xhr.upload.onprogress = (e) => onProgress?.(e.loaded);
    xhr.onload = () => {
      if (xhr.status === 401) return reject(new NeedConnect());
      if (xhr.status < 200 || xhr.status >= 300) {
        let msg = mailMessages().errors.uploadRefused(xhr.status);
        try {
          msg = JSON.parse(xhr.responseText).error ?? msg;
        } catch {
          /* réponse non JSON */
        }
        return reject(new JmapError("upload", msg));
      }
      resolve(JSON.parse(xhr.responseText) as Uploaded);
    };
    xhr.onerror = () => reject(new JmapError("upload", mailMessages().errors.uploadInterrupted));
    xhr.send(file);
  });
}

/** Changements en direct : rappelle `onChange(accountId → { Email: état, … })` ; reconnexion automatique */
export function listen(session: Session, onChange: (changed: Record<string, Record<string, string>>) => void): () => void {
  const url = session.eventSourceUrl.replace("{types}", "*").replace("{closeafter}", "no").replace("{ping}", "30");
  let es: EventSource | null = null;
  let stopped = false;
  let retry = 1000;
  const open = () => {
    if (stopped) return;
    es = new EventSource(url, { withCredentials: true });
    es.addEventListener("state", (e) => {
      retry = 1000;
      try {
        const data = JSON.parse((e as MessageEvent).data) as { changed?: Record<string, Record<string, string>> };
        if (data.changed) onChange(data.changed);
      } catch {
        /* événement illisible ignoré */
      }
    });
    es.onerror = () => {
      es?.close();
      if (stopped) return;
      setTimeout(open, retry);
      retry = Math.min(retry * 2, 60_000);
    };
  };
  open();
  return () => {
    stopped = true;
    es?.close();
  };
}
