import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Archive, ArrowLeft, ChevronDown, Download, FileText, Folder, FolderInput, Forward, ImageOff, MailOpen, MoreHorizontal, PenLine, Reply, ReplyAll,
  ShieldAlert, ShieldCheck, Star, Trash2,
} from "lucide-react";
import { blobUrl, type BodyPart, type Email, type Mailbox, type Session } from "@/lib/jmap";
import { Badge } from "@/components/ui/badge";
import { Button, IconButton } from "@/components/ui/button";
import { Menu, MenuContent, MenuItem, MenuLabel, MenuTrigger, MoreMenu } from "@/components/ui/menu";
import { EmptyState, Notice, Skeleton } from "@/components/ui/states";
import { Tooltip } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";
import { bytes } from "@/lib/i18n";
import { addressList, displayName, longDate, mailboxName, shortDate, sortMailboxes } from "./format";
import { HtmlFrame } from "./html-frame";
import { useMailT } from "./i18n";
import { loadThread, setKeyword } from "./mail-data";
import { ROLE_ICON } from "./role-icon";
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

  if (error) return <EmptyState title={error} className="py-20" />;
  if (!emails) {
    return (
      <div role="status" aria-label={t.app.loading} className="grid gap-4 p-6 pt-20">
        <Skeleton className="h-6 w-2/3" />
        <div className="flex gap-3 pt-2"><Skeleton className="size-9 shrink-0 rounded-full" /><div className="grid flex-1 content-center gap-2"><Skeleton className="h-3.5 w-40" /><Skeleton className="h-3 w-56" /></div></div>
        <Skeleton className="h-40" />
      </div>
    );
  }
  if (emails.length === 0) return <EmptyState title={t.reader.notFound} className="py-20" />;

  const last = emails[emails.length - 1];
  const flagged = emails.some((e) => e.keywords.$flagged);
  const inJunk = box?.role === "junk";
  const ids = [threadId];
  return (
    <article className="flex h-full min-h-0 flex-col">
      <header className="flex h-13 shrink-0 items-center gap-0.5 border-b px-2 sm:px-4">
        <IconButton label={t.reader.back} hint={t.reader.backHint} onClick={onBack} className="lg:hidden"><ArrowLeft /></IconButton>
        {!readOnly && (
          <>
            {box?.role !== "archive" && <IconButton label={t.reader.archive} hint={t.reader.archiveHint} onClick={() => onAction("archive", ids)}><Archive /></IconButton>}
            <IconButton label={t.reader.delete} hint={box?.role === "trash" ? t.reader.deleteForeverHint : t.reader.trashHint} onClick={() => onAction("delete", ids)}><Trash2 /></IconButton>
            <IconButton label={t.reader.markUnread} hint={t.reader.unreadHint} onClick={() => onAction("unread", ids)}><MailOpen /></IconButton>
            <IconButton label={flagged ? t.reader.unflag : t.reader.flag} hint={t.reader.flagHint} onClick={() => onAction(flagged ? "unflag" : "flag", ids)}>
              <Star className={cn(flagged && "fill-warning text-warning")} />
            </IconButton>
            <MoveMenu boxes={boxes} current={box?.id ?? null} onMove={(to) => onMove(ids, to)} />
          </>
        )}
        <div className="ml-auto flex items-center gap-0.5">
          <IconButton label={t.reader.reply} hint={t.reader.replyHint} onClick={() => onCompose("reply", last)}><Reply /></IconButton>
          <IconButton label={t.reader.replyAll} hint={t.reader.replyAllHint} onClick={() => onCompose("replyAll", last)} className="max-sm:hidden"><ReplyAll /></IconButton>
          <IconButton label={t.reader.forward} hint={t.reader.forwardHint} onClick={() => onCompose("forward", last)} className="max-sm:hidden"><Forward /></IconButton>
          <span className={cn(readOnly && "sm:hidden")}>
            <MoreMenu label={t.reader.more}>
              <MenuItem icon={ReplyAll} className="sm:hidden" onSelect={() => onCompose("replyAll", last)}>{t.reader.replyAll}</MenuItem>
              <MenuItem icon={Forward} className="sm:hidden" onSelect={() => onCompose("forward", last)}>{t.reader.forward}</MenuItem>
              {!readOnly && <MenuItem icon={inJunk ? ShieldCheck : ShieldAlert} onSelect={() => onAction(inJunk ? "notspam" : "spam", ids)}>{inJunk ? t.reader.notSpam : t.reader.reportSpam}</MenuItem>}
            </MoreMenu>
          </span>
        </div>
      </header>
      <div className="min-h-0 flex-1 overflow-y-auto">
        <h1 className="px-4 pt-5 pb-4 text-xl leading-snug font-semibold tracking-tight break-words sm:px-6">{last.subject || t.reader.noSubject}</h1>
        <div className="grid grid-cols-[minmax(0,1fr)] gap-3 px-2 pb-24 sm:px-6">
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
          <div className="flex flex-wrap gap-2 pt-2 max-sm:px-2">
            <Button variant="outline" onClick={() => onCompose("reply", last)}><Reply /> {t.reader.reply}</Button>
            <Button variant="outline" onClick={() => onCompose("replyAll", last)}><ReplyAll /> {t.reader.replyAll}</Button>
            <Button variant="outline" onClick={() => onCompose("forward", last)}><Forward /> {t.reader.forward}</Button>
          </div>
        </div>
      </div>
    </article>
  );
}

function MoveMenu({ boxes, current, onMove }: { boxes: Mailbox[]; current: string | null; onMove: (to: string) => void }) {
  const t = useMailT();
  const options = useMemo(() => sortMailboxes(boxes).filter(({ box }) => box.id !== current && box.role !== "drafts"), [boxes, current]);
  return (
    <Menu modal={false}>
      <Tooltip text={t.reader.moveTo}>
        <MenuTrigger asChild><Button variant="ghost" size="icon" aria-label={t.reader.moveTo} className="data-[state=open]:bg-muted data-[state=open]:text-foreground"><FolderInput /></Button></MenuTrigger>
      </Tooltip>
      <MenuContent align="start">
        <MenuLabel>{t.reader.moveTo}</MenuLabel>
        {options.map(({ box, depth }) => {
          const Icon = (box.role && ROLE_ICON[box.role]) || Folder;
          return <MenuItem key={box.id} onSelect={() => onMove(box.id)} style={{ paddingLeft: `${0.5 + depth}rem` }}><Icon /><span className="truncate">{mailboxName(box)}</span></MenuItem>;
        })}
      </MenuContent>
    </Menu>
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
    <section className={cn("rounded-xl border bg-card", !open && "cursor-pointer transition-colors hover:bg-muted/40")} onClick={open ? undefined : onToggle}>
      <div className={cn("flex items-start gap-3 p-3.5 sm:p-4", open && "cursor-pointer")} onClick={open ? onToggle : undefined}>
        <SenderAvatar address={from} />
        <div className="min-w-0 flex-1">
          <div className="flex items-baseline gap-2">
            <button type="button" aria-expanded={open} className="min-w-0 truncate rounded-sm text-left font-medium">{displayName(from)}</button>
            {draft && <Badge variant="warning">{t.reader.draft}</Badge>}
            <time className="ml-auto shrink-0 text-xs text-muted-foreground" title={longDate(e.receivedAt)} dateTime={e.receivedAt}>
              {shortDate(e.receivedAt)}
            </time>
          </div>
          {open ? (
            <button type="button" className="relative flex max-w-full items-center gap-1 rounded-sm text-left text-muted-foreground before:absolute before:-inset-y-2 before:inset-x-0 hover:text-foreground" aria-expanded={details}
              onClick={(ev) => {
                ev.stopPropagation();
                setDetails((d) => !d);
              }}>
              <span className="truncate">{t.reader.recipients(addressList(e.to), addressList(e.cc))}</span>
              <ChevronDown className={cn("size-3.5 shrink-0 transition-transform", details && "rotate-180")} />
            </button>
          ) : (
            <p className="truncate text-muted-foreground">{e.preview}</p>
          )}
        </div>
      </div>
      {open && details && (
        <dl className="mx-3.5 mb-3.5 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 rounded-lg bg-muted/60 px-3.5 py-3 text-xs sm:mx-4">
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
        <div className="px-3.5 pb-3.5 sm:px-4 sm:pb-4">
          {html && blocked > 0 && !allowRemote && (
            <Notice icon={ImageOff} className="mb-3" action={<Button size="sm" variant="outline" onClick={() => setAllowRemote(true)}>{t.reader.showImages}</Button>}>
              {t.reader.imagesBlocked}
            </Notice>
          )}
          {html ? (
            <HtmlFrame html={html} cids={cids} allowRemote={allowRemote} onBlocked={onBlocked} title={t.reader.messageFrom(displayName(from))} />
          ) : (
            <TextBody text={text ?? e.preview} />
          )}
          {truncated && <p className="mt-2 text-xs text-muted-foreground">{t.reader.truncated}</p>}
          {files.length > 0 && <Attachments session={session} accountId={accountId} parts={files} />}
          {draft && (
            <Button size="sm" variant="outline" className="mt-3" onClick={() => onCompose("edit", e)}><PenLine /> {t.reader.editDraft}</Button>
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
    out.push(<a key={m.index} href={m[0]} target="_blank" rel="noopener noreferrer nofollow" className="text-link underline-offset-3 hover:underline">{m[0]}</a>);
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
          aria-expanded={showQuote} title={t.reader.showQuote}
          className="relative mt-2 inline-flex h-5 items-center rounded-sm bg-muted px-1.5 text-muted-foreground before:absolute before:-inset-2.5 hover:text-foreground" aria-label={t.reader.showQuote}>
          <MoreHorizontal className="size-4" />
        </button>
      )}
    </div>
  );
}

function Attachments({ session, accountId, parts }: { session: Session; accountId: string; parts: BodyPart[] }) {
  const t = useMailT();
  return (
    <div className="mt-4 flex flex-wrap gap-2">
      {parts.map((p, i) => {
        if (!p.blobId) return null;
        const name = p.name ?? t.reader.attachmentName(i + 1);
        const image = /^image\/(png|jpe?g|gif|webp|avif|bmp)$/i.test(p.type);
        return (
          <a
            key={`${p.blobId}-${i}`}
            href={blobUrl(session, accountId, p.blobId, name, p.type)}
            download={name}
            className="flex w-full max-w-72 items-center gap-2.5 rounded-lg border p-2 pr-3 text-xs transition-colors hover:border-input hover:bg-muted/40 sm:w-auto"
            title={t.reader.download(name)}
          >
            {image ? (
              <img src={blobUrl(session, accountId, p.blobId, name, p.type, true)} alt="" loading="lazy" className="size-10 shrink-0 rounded-sm object-cover" />
            ) : (
              <span className="grid size-10 shrink-0 place-items-center rounded-sm bg-muted text-muted-foreground"><FileText className="size-5" /></span>
            )}
            <span className="min-w-0 flex-1">
              <span className="block truncate font-medium">{name}</span>
              <span className="text-muted-foreground">{bytes(p.size)}</span>
            </span>
            <Download className="size-4 shrink-0 text-muted-foreground" />
          </a>
        );
      })}
    </div>
  );
}
