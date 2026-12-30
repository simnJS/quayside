import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Archive, ArrowLeft, ChevronDown, Download, FileText, Forward, ImageOff, Loader2, Mail, MailOpen, MoreHorizontal, Reply, ReplyAll,
  ShieldAlert, ShieldCheck, Star, Trash2,
} from "lucide-react";
import { blobUrl, type BodyPart, type Email, type Mailbox, type Session } from "@/lib/jmap";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/input";
import { cn } from "@/lib/utils";
import { bytes } from "@/lib/i18n";
import { addressList, displayName, longDate, mailboxName, shortDate, sortMailboxes } from "./format";
import { HtmlFrame } from "./html-frame";
import { useMailT } from "./i18n";
import { loadThread, setKeyword } from "./mail-data";
import { SenderAvatar } from "./sender-avatar";

export type ThreadAction = "archive" | "delete" | "spam" | "notspam" | "unread" | "flag" | "unflag";
export type ReplyMode = "reply" | "replyAll" | "forward" | "edit";

export function Reader({ session, accountId, threadId, version, boxes, box, readOnly, onBack, onAction, onMove, onCompose, onLoaded }: {
  session: Session;
  accountId: string;
  threadId: string;
  version: number;
  boxes: Mailbox[];
  box: Mailbox | null;
  readOnly: boolean;
  onBack: () => void;
  onAction: (action: ThreadAction, threadIds: string[]) => void;
  onMove: (threadIds: string[], to: string) => void;
  onCompose: (mode: ReplyMode, email: Email) => void;
  onLoaded: (emails: Email[]) => void;
}) {
  const t = useMailT();
  const [emails, setEmails] = useState<Email[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());

  useEffect(() => {
    let stop = false;
    setError(null);
    loadThread(session, accountId, threadId)
      .then((list) => {
        if (stop) return;
        setEmails(list);
        onLoaded(list);
        // Ouverts : non lus + le dernier ; les autres repliés
        setExpanded((prev) => {
          const next = new Set(prev);
          list.forEach((e, i) => (!e.keywords.$seen || i === list.length - 1) && next.add(e.id));
          return next;
        });
        const unread = list.filter((e) => !e.keywords.$seen && !e.keywords.$draft).map((e) => e.id);
        if (unread.length && !readOnly) setKeyword(session, accountId, unread, "$seen", true).catch(() => {});
      })
      .catch((e: Error) => !stop && setError(e.message));
    return () => {
      stop = true;
    };
  }, [session, accountId, threadId, version, readOnly, onLoaded]);

  useEffect(() => setExpanded(new Set()), [threadId]);

  if (error) return <p className="p-8 text-center text-sm text-destructive">{error}</p>;
  if (!emails) {
    return (
      <div className="grid h-full place-items-center text-muted-foreground">
        <Loader2 className="size-5 animate-spin" />
      </div>
    );
  }
  if (emails.length === 0) return <p className="p-8 text-center text-sm text-muted-foreground">{t.reader.notFound}</p>;

  const last = emails[emails.length - 1];
  const flagged = emails.some((e) => e.keywords.$flagged);
  const inJunk = box?.role === "junk";
  const ids = [threadId];
  return (
    <article className="flex h-full min-h-0 flex-col">
      <header className="flex shrink-0 items-center gap-1 border-b px-2 py-1.5 sm:px-3">
        <Button variant="ghost" size="icon" onClick={onBack} aria-label={t.reader.back} title={t.reader.backHint} className="lg:hidden">
          <ArrowLeft />
        </Button>
        {!readOnly && (
          <>
            {box?.role !== "archive" && (
              <Button variant="ghost" size="icon" onClick={() => onAction("archive", ids)} aria-label={t.reader.archive} title={t.reader.archiveHint}><Archive /></Button>
            )}
            <Button variant="ghost" size="icon" onClick={() => onAction("delete", ids)} aria-label={t.reader.delete} title={box?.role === "trash" ? t.reader.deleteForeverHint : t.reader.trashHint}>
              <Trash2 />
            </Button>
            <Button variant="ghost" size="icon" onClick={() => onAction(inJunk ? "notspam" : "spam", ids)}
              aria-label={inJunk ? t.reader.notSpam : t.reader.spam} title={inJunk ? t.reader.notSpam : t.reader.reportSpam}>
              {inJunk ? <ShieldCheck /> : <ShieldAlert />}
            </Button>
            <Button variant="ghost" size="icon" onClick={() => onAction("unread", ids)} aria-label={t.reader.markUnread} title={t.reader.unreadHint}><MailOpen /></Button>
            <Button variant="ghost" size="icon" onClick={() => onAction(flagged ? "unflag" : "flag", ids)} aria-label={flagged ? t.reader.unflag : t.reader.flag} title={t.reader.flagHint}>
              <Star className={cn(flagged && "fill-warning text-warning")} />
            </Button>
            <MoveSelect boxes={boxes} current={box?.id ?? null} onMove={(to) => onMove(ids, to)} />
          </>
        )}
        <div className="ml-auto flex items-center gap-1">
          <Button variant="ghost" size="icon" onClick={() => onCompose("reply", last)} aria-label={t.reader.reply} title={t.reader.replyHint}><Reply /></Button>
          <Button variant="ghost" size="icon" onClick={() => onCompose("replyAll", last)} aria-label={t.reader.replyAll} title={t.reader.replyAllHint} className="hidden sm:inline-flex">
            <ReplyAll />
          </Button>
          <Button variant="ghost" size="icon" onClick={() => onCompose("forward", last)} aria-label={t.reader.forward} title={t.reader.forwardHint}><Forward /></Button>
        </div>
      </header>
      <div className="min-h-0 flex-1 overflow-y-auto">
        <h1 className="px-4 pt-4 pb-2 text-lg leading-snug font-semibold tracking-tight sm:px-6 sm:text-xl">{last.subject || t.reader.noSubject}</h1>
        <div className="grid gap-3 px-2 pb-24 sm:px-4">
          {emails.map((e) => (
            <MessageView
              key={e.id}
              session={session}
              accountId={accountId}
              email={e}
              open={expanded.has(e.id)}
              onToggle={() => setExpanded((s) => {
                const n = new Set(s);
                if (n.has(e.id)) n.delete(e.id);
                else n.add(e.id);
                return n;
              })}
              onCompose={onCompose}
            />
          ))}
          <div className="flex flex-wrap gap-2 px-2 pt-2">
            <Button variant="outline" onClick={() => onCompose("reply", last)}><Reply /> {t.reader.reply}</Button>
            <Button variant="outline" onClick={() => onCompose("replyAll", last)}><ReplyAll /> {t.reader.replyAll}</Button>
            <Button variant="outline" onClick={() => onCompose("forward", last)}><Forward /> {t.reader.forward}</Button>
          </div>
        </div>
      </div>
    </article>
  );
}

function MoveSelect({ boxes, current, onMove }: { boxes: Mailbox[]; current: string | null; onMove: (to: string) => void }) {
  const t = useMailT();
  const options = useMemo(() => sortMailboxes(boxes).filter(({ box }) => box.id !== current && box.role !== "drafts"), [boxes, current]);
  return (
    <Select
      aria-label={t.reader.moveTo}
      title={t.reader.moveToHint}
      className="h-8 w-auto max-w-36 border-dashed text-xs"
      value=""
      onChange={(e) => e.target.value && onMove(e.target.value)}
    >
      <option value="">{t.reader.move}</option>
      {options.map(({ box, depth }) => (
        <option key={box.id} value={box.id}>{" ".repeat(depth * 2)}{mailboxName(box)}</option>
      ))}
    </Select>
  );
}

function MessageView({ session, accountId, email: e, open, onToggle, onCompose }: {
  session: Session;
  accountId: string;
  email: Email;
  open: boolean;
  onToggle: () => void;
  onCompose: (mode: ReplyMode, email: Email) => void;
}) {
  const t = useMailT();
  const [details, setDetails] = useState(false);
  const [allowRemote, setAllowRemote] = useState(false);
  const [blocked, setBlocked] = useState(0);
  const onBlocked = useCallback((n: number) => setBlocked(n), []);
  const from = e.from?.[0];
  const draft = !!e.keywords.$draft;

  const htmlPart = e.htmlBody?.find((p) => p.type === "text/html");
  const html = htmlPart?.partId ? e.bodyValues?.[htmlPart.partId]?.value : undefined;
  const textPart = e.textBody?.find((p) => p.type === "text/plain");
  const text = textPart?.partId ? e.bodyValues?.[textPart.partId]?.value : undefined;
  const truncated = (htmlPart?.partId && e.bodyValues?.[htmlPart.partId]?.isTruncated) || (textPart?.partId && e.bodyValues?.[textPart.partId]?.isTruncated);

  // Images intégrées (cid:) → URL du proxy ; elles ne sont plus listées comme pièces jointes
  const cids = useMemo(() => {
    const out: Record<string, string> = {};
    for (const p of e.attachments ?? []) {
      if (p.cid && p.blobId && /^image\/(png|jpe?g|gif|webp|avif|bmp)$/i.test(p.type)) {
        out[p.cid.replace(/^<|>$/g, "").toLowerCase()] = blobUrl(session, accountId, p.blobId, p.name ?? "image", p.type, true);
      }
    }
    return out;
  }, [e.attachments, session, accountId]);
  const files = (e.attachments ?? []).filter((p) => !(p.cid && html?.includes(`cid:${p.cid.replace(/^<|>$/g, "")}`)));

  return (
    <section className={cn("rounded-xl border bg-card", !open && "cursor-pointer hover:bg-muted/40")} onClick={open ? undefined : onToggle}>
      <div className="flex items-start gap-3 p-3 sm:p-4" onClick={open ? onToggle : undefined}>
        <SenderAvatar address={from} />
        <div className="min-w-0 flex-1">
          <div className="flex items-baseline gap-2">
            <span className="min-w-0 truncate font-medium">{displayName(from)}</span>
            {draft && <span className="shrink-0 rounded bg-warning/15 px-1.5 text-xs text-warning">{t.reader.draft}</span>}
            <time className="ml-auto shrink-0 text-xs text-muted-foreground" title={longDate(e.receivedAt)} dateTime={e.receivedAt}>
              {shortDate(e.receivedAt)}
            </time>
          </div>
          {open ? (
            <button type="button" className="flex max-w-full items-center gap-1 text-left text-xs text-muted-foreground hover:text-foreground"
              onClick={(ev) => {
                ev.stopPropagation();
                setDetails((d) => !d);
              }}>
              <span className="truncate">{t.reader.recipients(addressList(e.to), addressList(e.cc))}</span>
              <ChevronDown className={cn("size-3 shrink-0 transition", details && "rotate-180")} />
            </button>
          ) : (
            <p className="truncate text-xs text-muted-foreground">{e.preview}</p>
          )}
        </div>
      </div>
      {open && details && (
        <dl className="mx-3 mb-3 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 rounded-lg bg-muted/50 p-3 text-xs sm:mx-4">
          <dt className="text-muted-foreground">{t.reader.from}</dt><dd className="min-w-0 break-words">{addressList(e.from)}</dd>
          {e.replyTo?.length ? <><dt className="text-muted-foreground">{t.reader.replyTo}</dt><dd className="min-w-0 break-words">{addressList(e.replyTo)}</dd></> : null}
          <dt className="text-muted-foreground">{t.reader.to}</dt><dd className="min-w-0 break-words">{addressList(e.to) || "—"}</dd>
          {e.cc?.length ? <><dt className="text-muted-foreground">{t.reader.cc}</dt><dd className="min-w-0 break-words">{addressList(e.cc)}</dd></> : null}
          {e.bcc?.length ? <><dt className="text-muted-foreground">{t.reader.bcc}</dt><dd className="min-w-0 break-words">{addressList(e.bcc)}</dd></> : null}
          <dt className="text-muted-foreground">{t.reader.date}</dt><dd>{longDate(e.sentAt ?? e.receivedAt)}</dd>
          <dt className="text-muted-foreground">{t.reader.size}</dt><dd>{bytes(e.size)}</dd>
        </dl>
      )}
      {open && (
        <div className="px-3 pb-3 sm:px-4 sm:pb-4">
          {html && blocked > 0 && !allowRemote && (
            <div className="mb-2 flex flex-wrap items-center gap-2 rounded-lg border border-dashed px-3 py-2 text-xs text-muted-foreground">
              <ImageOff className="size-4 shrink-0" />
              <span className="flex-1">{t.reader.imagesBlocked}</span>
              <Button size="sm" variant="outline" onClick={() => setAllowRemote(true)}>{t.reader.showImages}</Button>
            </div>
          )}
          {html ? (
            <HtmlFrame html={html} cids={cids} allowRemote={allowRemote} onBlocked={onBlocked} title={t.reader.messageFrom(displayName(from))} />
          ) : (
            <TextBody text={text ?? e.preview} />
          )}
          {truncated && <p className="mt-2 text-xs text-muted-foreground">{t.reader.truncated}</p>}
          {files.length > 0 && <Attachments session={session} accountId={accountId} parts={files} />}
          {draft && (
            <Button size="sm" variant="outline" className="mt-3" onClick={() => onCompose("edit", e)}><Mail /> {t.reader.editDraft}</Button>
          )}
        </div>
      )}
    </section>
  );
}

const URL_RE = /\bhttps?:\/\/[^\s<>"')\]]+[^\s<>"')\].,;:!?]/g;

function Linkified({ text }: { text: string }) {
  const out: React.ReactNode[] = [];
  let last = 0;
  for (const m of text.matchAll(URL_RE)) {
    out.push(text.slice(last, m.index));
    out.push(<a key={m.index} href={m[0]} target="_blank" rel="noopener noreferrer nofollow" className="text-primary underline-offset-2 hover:underline">{m[0]}</a>);
    last = (m.index ?? 0) + m[0].length;
  }
  out.push(text.slice(last));
  return <>{out}</>;
}

/** Texte brut : liens cliquables, citations (« > ») atténuées et repliées en fin de message */
function TextBody({ text }: { text: string }) {
  const t = useMailT();
  const [showQuote, setShowQuote] = useState(false);
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  // Bloc cité final (« Le …, X a écrit : » + lignes « > ») replié par défaut
  let cut = lines.length;
  for (let i = lines.length - 1; i >= 0; i--) {
    if (lines[i].startsWith(">") || lines[i].trim() === "") cut = i;
    else if (/a \u00e9crit\s*:$|wrote:$/.test(lines[i].trim()) && cut === i + 1) cut = i;
    else break;
  }
  const hasQuote = cut < lines.length && lines.slice(cut).some((l) => l.startsWith(">"));
  const shown = hasQuote && !showQuote ? lines.slice(0, cut) : lines;
  return (
    <div className="text-sm leading-relaxed break-words whitespace-pre-wrap">
      {shown.map((l, i) => (
        <div key={i} className={cn(l.startsWith(">") && "border-l-2 pl-2 text-muted-foreground")}>
          {l ? <Linkified text={l} /> : " "}
        </div>
      ))}
      {hasQuote && (
        <button type="button" onClick={() => setShowQuote((v) => !v)}
          className="mt-1 rounded-md border px-2 text-xs leading-5 text-muted-foreground hover:text-foreground" aria-label={t.reader.showQuote}>
          <MoreHorizontal className="inline size-3.5" />
        </button>
      )}
    </div>
  );
}

function Attachments({ session, accountId, parts }: { session: Session; accountId: string; parts: BodyPart[] }) {
  const t = useMailT();
  return (
    <div className="mt-3 flex flex-wrap gap-2">
      {parts.map((p, i) => {
        if (!p.blobId) return null;
        const name = p.name ?? t.reader.attachmentName(i + 1);
        const image = /^image\/(png|jpe?g|gif|webp|avif|bmp)$/i.test(p.type);
        return (
          <a
            key={`${p.blobId}-${i}`}
            href={blobUrl(session, accountId, p.blobId, name, p.type)}
            download={name}
            className="group flex w-full max-w-64 items-center gap-2 rounded-lg border bg-background/60 p-2 text-xs hover:border-primary/50 sm:w-auto"
            title={t.reader.download(name)}
          >
            {image ? (
              <img src={blobUrl(session, accountId, p.blobId, name, p.type, true)} alt="" loading="lazy" className="size-10 shrink-0 rounded object-cover" />
            ) : (
              <span className="grid size-10 shrink-0 place-items-center rounded bg-muted text-muted-foreground"><FileText className="size-5" /></span>
            )}
            <span className="min-w-0 flex-1">
              <span className="block truncate font-medium">{name}</span>
              <span className="text-muted-foreground">{bytes(p.size)}</span>
            </span>
            <Download className="size-4 shrink-0 text-muted-foreground group-hover:text-primary" />
          </a>
        );
      })}
    </div>
  );
}
