import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { toast } from "sonner";
import { Loader2, Maximize2, Minimize2, Paperclip, Send, Trash2, X } from "lucide-react";
import { NeedConnect, reconnect, upload, type Address, type Email, type Identity, type Mailbox, type Session } from "@/lib/jmap";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/input";
import { bytes } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import { byRole, displayName, forwardBlock, parseAddress, plainText, prefixed, quote, shortTime } from "./format";
import { mailMessages, useMailT } from "./i18n";
import { destroyEmails, loadIdentities, saveDraft, sendDraft, type Attachment, type Draft } from "./mail-data";
import type { ReplyMode } from "./reader";

export type ComposeInit = { mode: "new" } | { mode: ReplyMode; source: Email } | { mode: "to"; to: Address };

type Upload = { key: string; name: string; size: number; sent: number; done: Attachment | null; error: string | null };

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

export function Composer({ session, accountId, boxesOf, init, contacts, onClose, onSaved }: {
  session: Session;
  accountId: string;
  boxesOf: (accountId: string) => Mailbox[];
  init: ComposeInit;
  contacts: Address[];
  onClose: () => void;
  onSaved: () => void;
}) {
  const t = useMailT();
  const [account, setAccount] = useState(accountId);
  const [identities, setIdentities] = useState<Identity[] | null>(null);
  const [identityId, setIdentityId] = useState("");
  const [to, setTo] = useState<Address[]>([]);
  const [cc, setCc] = useState<Address[]>([]);
  const [bcc, setBcc] = useState<Address[]>([]);
  const [showCc, setShowCc] = useState(false);
  const [subject, setSubject] = useState("");
  const [body, setBody] = useState("");
  const [uploads, setUploads] = useState<Upload[]>([]);
  const [draftId, setDraftId] = useState<string | null>(null);
  const [savedAt, setSavedAt] = useState<Date | null>(null);
  const [busy, setBusy] = useState<"send" | "save" | null>(null);
  const [dirty, setDirty] = useState(false);
  const [minimized, setMinimized] = useState(false);
  const [dragging, setDragging] = useState(false);
  const bodyRef = useRef<HTMLTextAreaElement>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const source = "source" in init ? init.source : null;
  const replyMeta = useRef<{ inReplyTo: string[] | null; references: string[] | null; replyOf: string | null }>({ inReplyTo: null, references: null, replyOf: null });

  // Identités : celles du compte affiché ; une boîte partagée sans droit d'envoi → la sienne
  useEffect(() => {
    let stop = false;
    (async () => {
      const primary = session.primaryAccounts["urn:ietf:params:jmap:mail"];
      let acc = accountId;
      let list = session.accounts[acc]?.accountCapabilities["urn:ietf:params:jmap:submission"] ? await loadIdentities(session, acc).catch(() => []) : [];
      if (list.length === 0 && primary && primary !== acc) {
        acc = primary;
        list = await loadIdentities(session, acc).catch(() => []);
      }
      if (stop) return;
      setAccount(acc);
      setIdentities(list);
      const mine = (a: Address[] | null | undefined) => list.find((i) => (a ?? []).some((x) => same(x.email, i.email)));
      const chosen = (source && (mine(source.to) ?? mine(source.cc) ?? mine(source.from))) ?? list.find((i) => same(i.email, session.accounts[acc]?.name ?? "")) ?? list[0];
      if (chosen) setIdentityId(chosen.id);
      prefill(list, chosen ?? null);
    })().catch((e) => {
      if (e instanceof NeedConnect) reconnect();
      else toast.error(e.message);
    });
    return () => {
      stop = true;
    };
    // Préremplissage une seule fois, à l'ouverture
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function prefill(list: Identity[], identity: Identity | null) {
    const file = mailMessages().composer.file;
    const sig = identity?.textSignature?.trim() ? `\n\n-- \n${identity.textSignature.trim()}\n` : "";
    const own = (a: Address) => list.some((i) => same(i.email, a.email));
    if (init.mode === "new") {
      setBody(sig);
      return;
    }
    if (init.mode === "to") {
      setTo([init.to]);
      setBody(sig);
      return;
    }
    const s = init.source;
    if (init.mode === "edit") {
      setTo(s.to ?? []);
      setCc(s.cc ?? []);
      setBcc(s.bcc ?? []);
      setShowCc(!!(s.cc?.length || s.bcc?.length));
      setSubject(s.subject ?? "");
      setBody(plainText(s));
      setDraftId(s.id);
      replyMeta.current = { inReplyTo: s.inReplyTo ?? null, references: s.references ?? null, replyOf: null };
      setUploads((s.attachments ?? []).filter((p) => p.blobId).map((p, i) => ({
        key: `${p.blobId}-${i}`, name: p.name ?? file, size: p.size, sent: p.size, error: null,
        done: { blobId: p.blobId!, name: p.name ?? file, type: p.type, size: p.size },
      })));
      return;
    }
    if (init.mode === "forward") {
      setSubject(prefixed("Fwd", s.subject));
      setBody(`${sig}${forwardBlock(s)}`);
      setUploads((s.attachments ?? []).filter((p) => p.blobId).map((p, i) => ({
        key: `${p.blobId}-${i}`, name: p.name ?? file, size: p.size, sent: p.size, error: null,
        done: { blobId: p.blobId!, name: p.name ?? file, type: p.type, size: p.size },
      })));
      return;
    }
    // Réponse : au « Répondre à », sinon à l'expéditeur ; à tous : les autres destinataires en copie (sans soi)
    const replyTo = s.replyTo?.length ? s.replyTo : s.from ?? [];
    const fromMe = (s.from ?? []).some(own);
    const primaryTo = fromMe ? s.to ?? [] : replyTo;
    setTo(primaryTo);
    if (init.mode === "replyAll") {
      const seen = new Set(primaryTo.map((a) => a.email.toLowerCase()));
      const rest = [...(s.to ?? []), ...(s.cc ?? [])].filter((a) => !own(a) && !seen.has(a.email.toLowerCase()) && (seen.add(a.email.toLowerCase()), true));
      setCc(rest);
      setShowCc(rest.length > 0);
    }
    setSubject(prefixed("Re", s.subject));
    setBody(`${sig}${quote(s)}`);
    const mid = s.messageId?.[0];
    replyMeta.current = {
      inReplyTo: mid ? [mid] : null,
      references: mid ? [...(s.references ?? []), mid] : s.references ?? null,
      replyOf: s.id,
    };
  }

  // Curseur en tête du corps (avant la signature et la citation)
  useEffect(() => {
    if (identities === null) return;
    const area = bodyRef.current;
    if (area && init.mode !== "new" && init.mode !== "to" && init.mode !== "edit") {
      area.focus();
      area.setSelectionRange(0, 0);
      area.scrollTop = 0;
    }
  }, [identities, init.mode]);

  const identity = identities?.find((i) => i.id === identityId) ?? null;
  const boxes = boxesOf(account);
  const drafts = byRole(boxes, "drafts");
  const sent = byRole(boxes, "sent");

  const draft = useCallback((): Draft | null => {
    if (!identity) return null;
    return {
      accountId: account,
      identityId: identity.id,
      from: { name: identity.name || null, email: identity.email },
      to, cc, bcc, subject, body,
      attachments: uploads.flatMap((u) => (u.done ? [u.done] : [])),
      ...replyMeta.current,
      draftId,
    };
  }, [identity, account, to, cc, bcc, subject, body, uploads, draftId]);

  const save = useCallback(async (silent = true) => {
    const d = draft();
    if (!d || !drafts) return;
    setBusy("save");
    try {
      const id = await saveDraft(session, d, drafts.id);
      setDraftId(id);
      setSavedAt(new Date());
      setDirty(false);
      onSaved();
    } catch (e) {
      if (e instanceof NeedConnect) reconnect();
      else if (!silent) toast.error((e as Error).message);
    } finally {
      setBusy(null);
    }
  }, [draft, drafts, session, onSaved]);

  // Brouillon enregistré 4 s après la dernière frappe
  useEffect(() => {
    if (!dirty || busy) return;
    const timer = setTimeout(() => save(true), 4000);
    return () => clearTimeout(timer);
  }, [dirty, busy, save, to, cc, bcc, subject, body]);

  const touch = <T,>(set: (v: T) => void) => (v: T) => {
    set(v);
    setDirty(true);
  };

  async function send() {
    const d = draft();
    if (!d || !drafts || !sent) return toast.error(t.composer.noFolders);
    if (d.to.length + d.cc.length + d.bcc.length === 0) return toast.error(t.composer.noRecipient);
    if (uploads.some((u) => !u.done && !u.error)) return toast.error(t.composer.uploading);
    if (!d.subject.trim() && !confirm(t.composer.noSubjectConfirm)) return;
    setBusy("send");
    try {
      await sendDraft(session, d, drafts.id, sent.id);
      toast.success(mailMessages().composer.sent);
      onSaved();
      onClose();
    } catch (e) {
      if (e instanceof NeedConnect) reconnect();
      else toast.error((e as Error).message);
      setBusy(null);
    }
  }

  async function discard() {
    if ((dirty || draftId) && !confirm(t.composer.discardConfirm)) return;
    if (draftId) await destroyEmails(session, account, [draftId]).catch(() => {});
    onSaved();
    onClose();
  }

  async function close() {
    if (dirty) await save(true);
    onClose();
  }

  function addFiles(files: FileList | File[]) {
    for (const file of Array.from(files)) {
      if (file.size > 50_000_000) {
        toast.error(t.composer.tooBig(file.name));
        continue;
      }
      const key = `${Date.now()}-${Math.random()}`;
      setUploads((u) => [...u, { key, name: file.name, size: file.size, sent: 0, done: null, error: null }]);
      upload(session, account, file, (n) => setUploads((u) => u.map((x) => (x.key === key ? { ...x, sent: n } : x))))
        .then((r) => {
          setUploads((u) => u.map((x) => (x.key === key ? { ...x, sent: file.size, done: { blobId: r.blobId, name: file.name, type: r.type || file.type || "application/octet-stream", size: r.size } } : x)));
          setDirty(true);
        })
        .catch((e: Error) => {
          if (e instanceof NeedConnect) reconnect();
          setUploads((u) => u.map((x) => (x.key === key ? { ...x, error: e.message } : x)));
        });
    }
  }

  const onKey = (e: React.KeyboardEvent) => {
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
      e.preventDefault();
      void send();
    } else if (e.key === "Escape") {
      e.preventDefault();
      void close();
    }
  };

  const title = subject.trim() || (init.mode === "forward" ? t.composer.forward : init.mode === "reply" || init.mode === "replyAll" ? t.composer.reply : t.composer.newMessage);
  return (
    <div
      role="dialog"
      aria-label={title}
      onKeyDown={onKey}
      className={cn(
        "fixed z-50 flex flex-col overflow-hidden border bg-card shadow-2xl",
        "inset-0 sm:inset-auto sm:right-4 sm:bottom-0 sm:w-[min(640px,calc(100vw-2rem))] sm:rounded-t-xl",
        minimized ? "sm:h-11" : "sm:h-[min(640px,calc(100dvh-5rem))]",
      )}
      onDragOver={(e) => {
        if (e.dataTransfer.types.includes("Files")) {
          e.preventDefault();
          setDragging(true);
        }
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        if (e.dataTransfer.files.length) addFiles(e.dataTransfer.files);
      }}
    >
      <div className="flex h-11 shrink-0 items-center gap-2 border-b bg-muted/40 px-3">
        <span className="min-w-0 flex-1 truncate text-sm font-medium">{title}</span>
        <span className="hidden text-xs text-muted-foreground sm:inline">
          {busy === "save" ? t.composer.saving : savedAt ? t.composer.savedAt(shortTime(savedAt)) : ""}
        </span>
        <Button variant="ghost" size="icon" className="hidden size-7 sm:inline-flex" aria-label={minimized ? t.composer.expand : t.composer.minimize} onClick={() => setMinimized((m) => !m)}>
          {minimized ? <Maximize2 /> : <Minimize2 />}
        </Button>
        <Button variant="ghost" size="icon" className="size-7" aria-label={t.composer.close} title={t.composer.closeHint} onClick={() => void close()}>
          <X />
        </Button>
      </div>
      {!minimized && (
        <>
          <div className="grid shrink-0 gap-px border-b text-sm [&>*]:min-w-0">
            <Row label={t.composer.from}>
              {identities === null ? (
                <Loader2 className="size-4 animate-spin text-muted-foreground" />
              ) : identities.length === 0 ? (
                <span className="text-xs text-destructive">{t.composer.noIdentity}</span>
              ) : (
                <Select value={identityId} onChange={(e) => touch(setIdentityId)(e.target.value)} className="h-8 border-0 bg-transparent px-0 shadow-none focus-visible:ring-0">
                  {identities.map((i) => <option key={i.id} value={i.id}>{i.name ? `${i.name} <${i.email}>` : i.email}</option>)}
                </Select>
              )}
            </Row>
            <Row label={t.composer.to} extra={!showCc && <button type="button" className="text-xs text-muted-foreground hover:text-foreground" onClick={() => setShowCc(true)}>{t.composer.showCc}</button>}>
              <Recipients value={to} onChange={touch(setTo)} contacts={contacts} autoFocus={init.mode === "new" || init.mode === "forward"} label={t.composer.recipients} />
            </Row>
            {showCc && (
              <>
                <Row label={t.composer.cc}><Recipients value={cc} onChange={touch(setCc)} contacts={contacts} label={t.composer.ccLabel} /></Row>
                <Row label={t.composer.bcc}><Recipients value={bcc} onChange={touch(setBcc)} contacts={contacts} label={t.composer.bccLabel} /></Row>
              </>
            )}
            <Row label={t.composer.subject}>
              <input value={subject} onChange={(e) => touch(setSubject)(e.target.value)} className="h-8 w-full bg-transparent outline-none" aria-label={t.composer.subject} />
            </Row>
          </div>
          <div className="relative min-h-0 flex-1">
            <textarea
              ref={bodyRef}
              value={body}
              onChange={(e) => touch(setBody)(e.target.value)}
              onPaste={(e) => {
                if (e.clipboardData.files.length) {
                  e.preventDefault();
                  addFiles(e.clipboardData.files);
                }
              }}
              aria-label={t.composer.body}
              className="h-full w-full resize-none bg-transparent px-4 py-3 text-sm leading-relaxed outline-none"
              placeholder={t.composer.placeholder}
              autoFocus={init.mode === "to"}
            />
            {dragging && (
              <div className="pointer-events-none absolute inset-2 grid place-items-center rounded-lg border-2 border-dashed border-primary bg-primary/10 text-sm font-medium text-primary">
                {t.composer.dropToAttach}
              </div>
            )}
          </div>
          {uploads.length > 0 && (
            <ul className="flex max-h-28 shrink-0 flex-wrap gap-1.5 overflow-y-auto border-t px-3 py-2">
              {uploads.map((u) => (
                <li key={u.key} className={cn("relative flex max-w-56 items-center gap-1.5 overflow-hidden rounded-md border bg-background/60 py-1 pr-1 pl-2 text-xs", u.error && "border-destructive/50")}>
                  {!u.done && !u.error && <span className="absolute inset-y-0 left-0 bg-primary/15" style={{ width: `${Math.round((100 * u.sent) / Math.max(u.size, 1))}%` }} />}
                  <Paperclip className="relative size-3 shrink-0 text-muted-foreground" />
                  <span className="relative min-w-0 truncate" title={u.error ?? u.name}>{u.name}</span>
                  <span className={cn("relative shrink-0", u.error ? "text-destructive" : "text-muted-foreground")}>{u.error ? t.composer.failed : bytes(u.size)}</span>
                  <button type="button" aria-label={t.composer.remove(u.name)} className="relative rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground"
                    onClick={() => {
                      setUploads((x) => x.filter((y) => y.key !== u.key));
                      setDirty(true);
                    }}>
                    <X className="size-3" />
                  </button>
                </li>
              ))}
            </ul>
          )}
          <div className="flex shrink-0 items-center gap-2 border-t px-3 py-2 pb-[max(0.5rem,env(safe-area-inset-bottom))]">
            <Button onClick={() => void send()} disabled={busy === "send" || !identity}>
              {busy === "send" ? <Loader2 className="animate-spin" /> : <Send />} {t.composer.send}
            </Button>
            <span className="hidden text-xs text-muted-foreground md:inline">{t.composer.sendKey}</span>
            <input ref={fileRef} type="file" multiple hidden onChange={(e) => e.target.files && (addFiles(e.target.files), (e.target.value = ""))} />
            <Button variant="ghost" size="icon" aria-label={t.composer.attach} title={t.composer.attachHint} onClick={() => fileRef.current?.click()}>
              <Paperclip />
            </Button>
            <Button variant="ghost" size="icon" className="ml-auto text-muted-foreground hover:text-destructive" aria-label={t.composer.discard} title={t.composer.discard} onClick={() => void discard()}>
              <Trash2 />
            </Button>
          </div>
        </>
      )}
    </div>
  );
}

function Row({ label, children, extra }: { label: string; children: React.ReactNode; extra?: React.ReactNode }) {
  return (
    <div className="flex min-h-10 items-center gap-2 bg-card px-3 [&+&]:border-t">
      <span className="w-12 shrink-0 text-xs text-muted-foreground">{label}</span>
      <div className="min-w-0 flex-1">{children}</div>
      {extra}
    </div>
  );
}

/** Destinataires en pastilles ; saisie libre validée par virgule, Entrée ou sortie du champ ; suggestions */
function Recipients({ value, onChange, contacts, autoFocus, label }: {
  value: Address[];
  onChange: (v: Address[]) => void;
  contacts: Address[];
  autoFocus?: boolean;
  label: string;
}) {
  const t = useMailT();
  const [text, setText] = useState("");
  const [active, setActive] = useState(0);
  const [focused, setFocused] = useState(false);
  const suggestions = useMemo(() => {
    const q = text.trim().toLowerCase();
    if (!q) return [];
    const taken = new Set(value.map((a) => a.email.toLowerCase()));
    return contacts.filter((c) => !taken.has(c.email.toLowerCase()) && (c.email.toLowerCase().includes(q) || (c.name ?? "").toLowerCase().includes(q))).slice(0, 6);
  }, [text, contacts, value]);

  const commit = (raw: string) => {
    const parts = raw.split(/[,;\n]+/).map(parseAddress).filter((a): a is Address => !!a);
    const bad = raw.split(/[,;\n]+/).filter((p) => p.trim() && !parseAddress(p));
    if (parts.length) onChange([...value, ...parts.filter((p) => !value.some((v) => same(v.email, p.email)))]);
    setText(bad.join(", "));
    setActive(0);
  };

  return (
    <div className="relative flex flex-wrap items-center gap-1 py-1">
      {value.map((a) => (
        <span key={a.email} className="flex max-w-full items-center gap-1 rounded-full bg-primary/12 py-0.5 pr-1 pl-2 text-xs text-foreground" title={a.email}>
          <span className="truncate">{a.name ? displayName(a) : a.email}</span>
          <button type="button" aria-label={t.composer.remove(a.email)} className="rounded-full p-0.5 opacity-60 hover:bg-black/10 hover:opacity-100"
            onClick={() => onChange(value.filter((v) => v.email !== a.email))}>
            <X className="size-3" />
          </button>
        </span>
      ))}
      <input
        value={text}
        aria-label={label}
        autoFocus={autoFocus}
        onFocus={() => setFocused(true)}
        onBlur={() => {
          setFocused(false);
          if (text.trim()) commit(text);
        }}
        onChange={(e) => {
          const v = e.target.value;
          if (/[,;]$/.test(v)) commit(v);
          else setText(v);
          setActive(0);
        }}
        onKeyDown={(e) => {
          if (e.key === "Enter" && (text.trim() || suggestions.length)) {
            e.preventDefault();
            if (suggestions[active]) {
              onChange([...value, suggestions[active]]);
              setText("");
            } else commit(text);
          } else if (e.key === "Backspace" && !text && value.length) {
            onChange(value.slice(0, -1));
          } else if (e.key === "ArrowDown" && suggestions.length) {
            e.preventDefault();
            setActive((i) => (i + 1) % suggestions.length);
          } else if (e.key === "ArrowUp" && suggestions.length) {
            e.preventDefault();
            setActive((i) => (i - 1 + suggestions.length) % suggestions.length);
          }
        }}
        className="h-7 min-w-32 flex-1 bg-transparent outline-none"
        inputMode="email"
        autoComplete="off"
      />
      {focused && suggestions.length > 0 && (
        <ul role="listbox" className="absolute top-full left-0 z-10 mt-1 w-full max-w-sm overflow-hidden rounded-lg border bg-card text-sm shadow-lg">
          {suggestions.map((s, i) => (
            <li key={s.email} role="option" aria-selected={i === active}
              className={cn("cursor-pointer px-3 py-1.5", i === active && "bg-muted")}
              onMouseDown={(e) => {
                e.preventDefault();
                onChange([...value, s]);
                setText("");
              }}>
              <span className="font-medium">{displayName(s)}</span> <span className="text-xs text-muted-foreground">{s.email}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
