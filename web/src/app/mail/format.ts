// Mise en forme du webmail : dates, adresses, dossiers, citations
import { locale } from "@/lib/i18n";
import type { Address, Email, Mailbox, Role } from "@/lib/jmap";
import { mailMessages } from "./i18n";

/** Formats de date de la langue affichée (recréés quand elle change) */
let formats: { locale: string; time: Intl.DateTimeFormat; day: Intl.DateTimeFormat; fullDay: Intl.DateTimeFormat; long: Intl.DateTimeFormat } | null = null;

function dates() {
  const l = locale();
  if (formats?.locale !== l) {
    formats = {
      locale: l,
      time: new Intl.DateTimeFormat(l, { hour: "2-digit", minute: "2-digit" }),
      day: new Intl.DateTimeFormat(l, { day: "numeric", month: "short" }),
      fullDay: new Intl.DateTimeFormat(l, { day: "2-digit", month: "2-digit", year: "numeric" }),
      long: new Intl.DateTimeFormat(l, { weekday: "long", day: "numeric", month: "long", year: "numeric", hour: "2-digit", minute: "2-digit" }),
    };
  }
  return formats;
}

/** Liste : heure aujourd'hui, « 12 oct. » cette année, sinon « 12/10/2025 » */
export function shortDate(iso: string) {
  const d = new Date(iso);
  const now = new Date();
  const f = dates();
  if (d.toDateString() === now.toDateString()) return f.time.format(d);
  if (d.getFullYear() === now.getFullYear()) return f.day.format(d).replace(".", "");
  return f.fullDay.format(d);
}

export function longDate(iso: string) {
  return dates().long.format(new Date(iso));
}

/** Heure courte (brouillon enregistré à …) */
export function shortTime(d: Date) {
  return dates().time.format(d);
}

export function displayName(a: Address | undefined | null) {
  if (!a) return mailMessages().quote.unknown;
  return a.name?.trim() || a.email.split("@")[0];
}

export function formatAddress(a: Address) {
  return a.name ? `${a.name} <${a.email}>` : a.email;
}

export function addressList(list: Address[] | null | undefined) {
  return (list ?? []).map(formatAddress).join(", ");
}

/** Couleur stable par adresse (avatar à initiales, aucune requête externe) */
export function hue(email: string) {
  let h = 0;
  for (const c of email.toLowerCase()) h = (h * 31 + c.charCodeAt(0)) % 360;
  return h;
}

export function initials(a: Address | undefined | null) {
  const name = displayName(a);
  const parts = name.split(/[\s._-]+/).filter(Boolean);
  return ((parts[0]?.[0] ?? "?") + (parts.length > 1 ? parts[parts.length - 1][0] : "")).toUpperCase();
}

/** Adresse simple « Nom <a@b> » ou « a@b » → Address ; null si invalide */
export function parseAddress(raw: string): Address | null {
  const s = raw.trim().replace(/[,;]+$/, "");
  if (!s) return null;
  const m = /^(.*?)<([^>]+)>$/.exec(s);
  const email = (m ? m[2] : s).trim();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return null;
  const name = m ? m[1].trim().replace(/^"|"$/g, "") : "";
  return { name: name || null, email };
}

export const ROLE_ORDER: Role[] = ["inbox", "drafts", "sent", "archive", "junk", "trash"];

/** Nom affiché : celui du rôle dans la langue affichée pour les dossiers spéciaux, sinon le nom du dossier */
export function mailboxName(m: Mailbox) {
  const names: Partial<Record<NonNullable<Role>, string>> = mailMessages().roles;
  return (m.role && names[m.role]) || m.name;
}

/** Dossiers spéciaux d'abord (ordre fixe), puis les autres par ordre puis nom ; enfants sous leur parent */
export function sortMailboxes(list: Mailbox[]): { box: Mailbox; depth: number }[] {
  const rank = (m: Mailbox) => {
    const i = m.role ? ROLE_ORDER.indexOf(m.role) : -1;
    return i === -1 ? 100 + m.sortOrder : i;
  };
  const byParent = new Map<string | null, Mailbox[]>();
  for (const m of list) {
    const k = list.some((p) => p.id === m.parentId) ? m.parentId : null;
    byParent.set(k, [...(byParent.get(k) ?? []), m]);
  }
  const out: { box: Mailbox; depth: number }[] = [];
  const walk = (parent: string | null, depth: number) => {
    const kids = (byParent.get(parent) ?? []).sort((a, b) => rank(a) - rank(b) || mailboxName(a).localeCompare(mailboxName(b), locale()));
    for (const k of kids) {
      out.push({ box: k, depth });
      walk(k.id, depth + 1);
    }
  };
  walk(null, 0);
  return out;
}

export function byRole(list: Mailbox[], role: Role) {
  return list.find((m) => m.role === role) ?? null;
}

/** Préfixe de réponse ou de transfert sans doublon (« Re: Re: ») */
export function prefixed(prefix: "Re" | "Fwd", subject: string | null) {
  const s = (subject ?? "").trim();
  const re = prefix === "Re" ? /^(re|ré|aw|sv)\s*:/i : /^(fwd?|tr|wg)\s*:/i;
  return re.test(s) ? s : `${prefix}: ${s}`;
}

/** Texte d'un message (corps texte, sinon HTML aplati) */
export function plainText(e: Email): string {
  const part = e.textBody?.[0];
  const value = part?.partId ? e.bodyValues?.[part.partId]?.value : undefined;
  if (value !== undefined && part?.type === "text/plain") return value;
  const html = e.htmlBody?.[0]?.partId ? e.bodyValues?.[e.htmlBody[0].partId]?.value : undefined;
  if (html) {
    const doc = new DOMParser().parseFromString(html, "text/html");
    doc.querySelectorAll("style,script,head").forEach((n) => n.remove());
    doc.querySelectorAll("br").forEach((n) => n.replaceWith("\n"));
    doc.querySelectorAll("p,div,tr,li,h1,h2,h3,h4").forEach((n) => n.append("\n"));
    return (doc.body.textContent ?? "").replace(/\n{3,}/g, "\n\n").trim();
  }
  return value ?? e.preview ?? "";
}

/** Citation d'une réponse, dans la langue affichée */
export function quote(e: Email) {
  const t = mailMessages().quote;
  const who = e.from?.[0] ? formatAddress(e.from[0]) : t.someone;
  const lines = plainText(e).trimEnd().split("\n").map((l) => (l.startsWith(">") ? `>${l}` : `> ${l}`));
  return `\n\n${t.wrote(longDate(e.sentAt ?? e.receivedAt), who)}\n${lines.join("\n")}\n`;
}

export function forwardBlock(e: Email) {
  const t = mailMessages().quote;
  return [
    "",
    "",
    t.forwarded,
    t.from(addressList(e.from)),
    t.date(longDate(e.sentAt ?? e.receivedAt)),
    t.subject(e.subject ?? ""),
    t.to(addressList(e.to)),
    e.cc?.length ? t.cc(addressList(e.cc)) : null,
    "",
    plainText(e),
    "",
  ]
    .filter((l) => l !== null)
    .join("\n");
}
