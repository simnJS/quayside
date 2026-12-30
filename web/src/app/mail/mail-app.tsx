import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { toast } from "sonner";
import {
  Archive, Ban, ChevronRight, FilePen, SlidersHorizontal, FolderPlus, Inbox, Loader2, Mail, MailOpen, Menu, PenSquare, RefreshCw, Search, Send,
  ShieldAlert, Star, Trash2, Users, X, Folder,
} from "lucide-react";
import { NeedConnect, connectUrl, getSession, listen, reconnect, type Address, type Email, type Mailbox, type Role, type Session } from "@/lib/jmap";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { bytes, locale } from "@/lib/i18n";
import { pageTitle } from "@/lib/site";
import { cn } from "@/lib/utils";
import { Composer, type ComposeInit } from "./composer";
import { byRole, mailboxName, sortMailboxes } from "./format";
import { mailMessages, useMailT, type MailMessages } from "./i18n";
import {
  createMailbox, deleteMailbox, destroyEmails, ensureMailbox, loadAllMailboxes, loadList, loadQuota, moveEmails, renameMailbox, setKeyword, threadMembers,
  type ListPage, type ListQuery, type Quota,
} from "./mail-data";
import { MessageList } from "./message-list";
import { Reader, type ReplyMode, type ThreadAction } from "./reader";

const ROLE_ICON: Partial<Record<NonNullable<Role>, React.ComponentType<{ className?: string }>>> = {
  inbox: Inbox, drafts: FilePen, sent: Send, archive: Archive, junk: ShieldAlert, trash: Trash2,
};
const EMPTY_PAGE: ListPage = { ids: [], total: 0, emails: [], threadSizes: {} };
const MAIL_CAP = "urn:ietf:params:jmap:mail";

type Filter = "all" | "unread" | "flagged";

/** Raccourcis rappelés sous « Choisis une conversation » : touches, puis clé du libellé */
const SHORTCUTS: [string[], keyof MailMessages["app"]["keys"]][] = [
  [["c"], "compose"], [["j", "k"], "navigate"], [["r"], "reply"], [["a"], "replyAll"], [["f"], "forward"],
  [["e"], "archive"], [["#"], "delete"], [["s"], "flag"], [["u"], "unread"], [["/"], "search"],
];

/** `accountUrl`: page where users manage filters and rules (MAIL_ACCOUNT_URL), linked under the folders */
export function MailApp({ accountUrl }: { accountUrl: string | null }) {
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const t = useMailT();
  const [session, setSession] = useState<Session | null>(null);
  const [fatal, setFatal] = useState<string | null>(params.get("error"));
  const [boxes, setBoxes] = useState<Record<string, Mailbox[]>>({});
  const [page, setPage] = useState<ListPage>(EMPTY_PAGE);
  const [listKey, setListKey] = useState("");
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [cursor, setCursor] = useState<string | null>(null);
  const [compose, setCompose] = useState<ComposeInit | null>(null);
  const [drawer, setDrawer] = useState(false);
  const [version, setVersion] = useState(0);
  const [quota, setQuota] = useState<Quota | null>(null);
  const [search, setSearch] = useState(params.get("q") ?? "");
  const contacts = useRef(new Map<string, Address>());
  const searchRef = useRef<HTMLInputElement>(null);
  const lastAnchor = useRef<string | null>(null);

  // --- Session ---------------------------------------------------------------------------------------------
  useEffect(() => {
    // Retour d'une autorisation en échec (?error=) : pas de nouvel essai automatique, l'écran propose « Réessayer »
    if (new URLSearchParams(location.search).has("error")) return;
    getSession()
      .then(setSession)
      .catch((e) => {
        if (e instanceof NeedConnect) reconnect();
        else setFatal(e.message);
      });
  }, []);

  const accounts = useMemo(() => {
    if (!session) return [];
    return Object.entries(session.accounts)
      .filter(([, a]) => a.accountCapabilities[MAIL_CAP])
      .sort(([, a], [, b]) => Number(b.isPersonal) - Number(a.isPersonal) || a.name.localeCompare(b.name, locale()));
  }, [session]);
  const primary = session?.primaryAccounts[MAIL_CAP] ?? accounts[0]?.[0] ?? null;
  const accountId = (params.get("a") && accounts.some(([id]) => id === params.get("a")) ? params.get("a") : primary) ?? null;
  const account = accountId && session ? session.accounts[accountId] : null;
  const accountBoxes = useMemo(() => (accountId ? boxes[accountId] ?? [] : []), [boxes, accountId]);
  const mailboxId = params.get("m") ?? byRole(accountBoxes, "inbox")?.id ?? null;
  const box = accountBoxes.find((m) => m.id === mailboxId) ?? null;
  const thread = params.get("t");
  const q = params.get("q") ?? "";
  const filter = (params.get("f") as Filter) || "all";
  const readOnly = !!account?.isReadOnly;

  const nav = useCallback((patch: Record<string, string | null>, push = false) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(patch)) {
      if (v === null || v === "") next.delete(k);
      else next.set(k, v);
    }
    setParams(next, { replace: !push });
  }, [params, setParams]);

  // --- Dossiers de tous les comptes (compteurs de non-lus) --------------------------------------------------
  const refreshBoxes = useCallback(async (ids?: string[]) => {
    if (!session) return;
    const list = ids ?? accounts.map(([id]) => id);
    if (list.length === 0) return;
    const fresh = await loadAllMailboxes(session, list);
    setBoxes((prev) => ({ ...prev, ...fresh }));
  }, [session, accounts]);

  useEffect(() => {
    refreshBoxes().catch(() => {});
  }, [refreshBoxes]);

  useEffect(() => {
    if (!session || !accountId) return;
    loadQuota(session, accountId).then(setQuota).catch(() => setQuota(null));
  }, [session, accountId]);

  // --- Liste --------------------------------------------------------------------------------------------------
  const query: ListQuery = useMemo(() => ({
    mailboxId: q ? null : mailboxId,
    text: q,
    unread: filter === "unread",
    flagged: filter === "flagged",
  }), [mailboxId, q, filter]);
  const key = `${accountId}|${JSON.stringify(query)}`;

  const remember = useCallback((emails: Email[]) => {
    for (const e of emails) {
      for (const a of [...(e.from ?? []), ...(e.to ?? []), ...(e.cc ?? [])]) {
        const k = a.email.toLowerCase();
        if (!contacts.current.has(k) || (a.name && !contacts.current.get(k)?.name)) contacts.current.set(k, a);
      }
    }
  }, []);

  const reload = useCallback(async (soft = false) => {
    if (!session || !accountId || (!query.mailboxId && !query.text)) return;
    if (!soft) setLoading(true);
    try {
      const p = await loadList(session, accountId, query, 0);
      setPage((prev) => (soft && listKey === key && prev.emails.length > p.emails.length
        ? { ...p, emails: [...p.emails, ...prev.emails.slice(p.emails.length).filter((e) => !p.ids.includes(e.id))] }
        : p));
      setListKey(key);
      remember(p.emails);
    } catch (e) {
      if (e instanceof NeedConnect) reconnect();
      else toast.error((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [session, accountId, query, key, listKey, remember]);

  useEffect(() => {
    if (listKey !== key) {
      setPage(EMPTY_PAGE);
      setSelected(new Set());
      setCursor(null);
    }
    void reload(false);
    // Rechargement seulement quand la vue change
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, session]);

  const more = useCallback(async () => {
    if (!session || !accountId || loadingMore || page.emails.length >= page.total) return;
    setLoadingMore(true);
    try {
      const p = await loadList(session, accountId, query, page.emails.length);
      setPage((prev) => ({
        ids: [...prev.ids, ...p.ids],
        total: p.total,
        emails: [...prev.emails, ...p.emails.filter((e) => !prev.ids.includes(e.id))],
        threadSizes: { ...prev.threadSizes, ...p.threadSizes },
      }));
      remember(p.emails);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLoadingMore(false);
    }
  }, [session, accountId, query, page, loadingMore, remember]);

  // --- Temps réel -------------------------------------------------------------------------------------------
  const pending = useRef<{ boxes: Set<string>; list: boolean; t: ReturnType<typeof setTimeout> | null }>({ boxes: new Set(), list: false, t: null });
  const reloadRef = useRef(reload);
  reloadRef.current = reload;
  useEffect(() => {
    if (!session) return;
    return listen(session, (changed) => {
      const p = pending.current;
      for (const [acc, types] of Object.entries(changed)) {
        if (types.Mailbox || types.Email) p.boxes.add(acc);
        if (acc === accountId && (types.Email || types.Thread)) p.list = true;
      }
      if (p.t) clearTimeout(p.t);
      p.t = setTimeout(() => {
        const ids = [...p.boxes];
        p.boxes.clear();
        if (ids.length) refreshBoxes(ids).catch(() => {});
        if (p.list) {
          p.list = false;
          void reloadRef.current(true);
          setVersion((v) => v + 1);
        }
      }, 400);
    });
  }, [session, accountId, refreshBoxes]);

  // Non-lus dans le titre de l'onglet
  const unreadTotal = useMemo(() => Object.values(boxes).reduce((n, list) => n + (byRole(list, "inbox")?.unreadEmails ?? 0), 0), [boxes]);
  useEffect(() => {
    document.title = unreadTotal ? `(${unreadTotal}) ${pageTitle("Mail")}` : pageTitle("Mail");
  }, [unreadTotal]);

  // --- Actions --------------------------------------------------------------------------------------------------
  const removeFromList = (threadIds: string[]) => {
    setPage((p) => {
      const emails = p.emails.filter((e) => !threadIds.includes(e.threadId));
      return { ...p, emails, ids: emails.map((e) => e.id), total: Math.max(0, p.total - (p.emails.length - emails.length)) };
    });
    setSelected((s) => new Set([...s].filter((t) => !threadIds.includes(t))));
  };

  const act = useCallback(async (action: ThreadAction, threadIds: string[]) => {
    if (!session || !accountId || threadIds.length === 0) return;
    try {
      const members = await threadMembers(session, accountId, threadIds);
      const ids = members.map((m) => m.id);
      const inBox = (e: { mailboxIds: Record<string, boolean> }) => !box || !!e.mailboxIds[box.id];
      const nextThread = () => {
        if (!thread || !threadIds.includes(thread)) return;
        const i = page.emails.findIndex((e) => e.threadId === thread);
        const next = page.emails.slice(i + 1).find((e) => !threadIds.includes(e.threadId)) ?? page.emails.slice(0, i).reverse().find((e) => !threadIds.includes(e.threadId));
        nav({ t: window.innerWidth >= 1024 && next ? next.threadId : null });
      };
      switch (action) {
        case "flag":
        case "unflag":
          await setKeyword(session, accountId, ids, "$flagged", action === "flag");
          setPage((p) => ({ ...p, emails: p.emails.map((e) => (threadIds.includes(e.threadId) ? { ...e, keywords: { ...e.keywords, $flagged: action === "flag" } } : e)) }));
          break;
        case "unread":
          await setKeyword(session, accountId, ids.slice(-1), "$seen", false);
          setPage((p) => ({ ...p, emails: p.emails.map((e) => (threadIds.includes(e.threadId) ? { ...e, keywords: { ...e.keywords, $seen: false } } : e)) }));
          if (thread && threadIds.includes(thread)) nav({ t: null });
          break;
        case "archive": {
          const to = await ensureMailbox(session, accountId, accountBoxes, "archive", mailMessages().roles.archive);
          await moveEmails(session, accountId, members.filter(inBox), box?.id ?? null, to);
          removeFromList(threadIds);
          nextThread();
          toast.success(mailMessages().app.archived(threadIds.length));
          break;
        }
        case "delete": {
          const trash = byRole(accountBoxes, "trash");
          if (box?.role === "trash" || !trash) {
            if (!confirm(mailMessages().app.deleteForeverConfirm(threadIds.length))) return;
            await destroyEmails(session, accountId, members.filter(inBox).map((m) => m.id));
          } else {
            await moveEmails(session, accountId, members.filter(inBox), box?.id ?? null, trash.id);
          }
          removeFromList(threadIds);
          nextThread();
          toast.success(box?.role === "trash" ? mailMessages().app.deletedForever : mailMessages().app.trashed);
          break;
        }
        case "spam": {
          const junk = await ensureMailbox(session, accountId, accountBoxes, "junk", mailMessages().roles.junk);
          await moveEmails(session, accountId, members.filter(inBox), box?.id ?? null, junk, { "keywords/$junk": true, "keywords/$notjunk": null });
          removeFromList(threadIds);
          nextThread();
          toast.success(mailMessages().app.reportedSpam);
          break;
        }
        case "notspam": {
          const inbox = byRole(accountBoxes, "inbox");
          if (!inbox) return;
          await moveEmails(session, accountId, members.filter(inBox), box?.id ?? null, inbox.id, { "keywords/$junk": null, "keywords/$notjunk": true });
          removeFromList(threadIds);
          nextThread();
          toast.success(mailMessages().app.backToInbox);
          break;
        }
      }
      refreshBoxes([accountId]).catch(() => {});
    } catch (e) {
      if (e instanceof NeedConnect) reconnect();
      else toast.error((e as Error).message);
    }
  }, [session, accountId, accountBoxes, box, thread, page.emails, nav, refreshBoxes]);

  const move = useCallback(async (threadIds: string[], to: string) => {
    if (!session || !accountId) return;
    try {
      const members = await threadMembers(session, accountId, threadIds);
      await moveEmails(session, accountId, members.filter((e) => !box || e.mailboxIds[box.id]), box?.id ?? null, to);
      removeFromList(threadIds);
      if (thread && threadIds.includes(thread)) nav({ t: null });
      toast.success(mailMessages().app.movedTo(mailboxName(accountBoxes.find((m) => m.id === to)!)));
      refreshBoxes([accountId]).catch(() => {});
    } catch (e) {
      toast.error((e as Error).message);
    }
  }, [session, accountId, box, thread, accountBoxes, nav, refreshBoxes]);

  const open = useCallback((e: Email) => {
    setCursor(e.threadId);
    if (box?.role === "drafts" && e.keywords.$draft) {
      setCompose({ mode: "edit", source: e });
      return;
    }
    nav({ t: e.threadId }, true);
    if (!e.keywords.$seen) {
      setPage((p) => ({ ...p, emails: p.emails.map((x) => (x.threadId === e.threadId ? { ...x, keywords: { ...x.keywords, $seen: true } } : x)) }));
      setTimeout(() => refreshBoxes([accountId!]).catch(() => {}), 600);
    }
  }, [box, nav, refreshBoxes, accountId]);

  const toggle = useCallback((threadId: string, range: boolean) => {
    setSelected((s) => {
      const n = new Set(s);
      if (range && lastAnchor.current) {
        const ids = page.emails.map((e) => e.threadId);
        const [a, b] = [ids.indexOf(lastAnchor.current), ids.indexOf(threadId)].sort((x, y) => x - y);
        if (a >= 0) ids.slice(a, b + 1).forEach((t) => n.add(t));
      } else if (n.has(threadId)) n.delete(threadId);
      else n.add(threadId);
      lastAnchor.current = threadId;
      return n;
    });
  }, [page.emails]);

  const startCompose = useCallback((mode: ReplyMode, email: Email) => setCompose({ mode, source: email }), []);

  // --- Raccourcis clavier ----------------------------------------------------------------------------------
  useEffect(() => {
    const onKey = (ev: KeyboardEvent) => {
      const target = ev.target as HTMLElement;
      if (compose || ev.ctrlKey || ev.metaKey || ev.altKey || target.closest("input,textarea,select,[contenteditable=true]")) return;
      const list = page.emails;
      const at = list.findIndex((e) => e.threadId === (cursor ?? thread));
      const go = (i: number) => {
        const e = list[Math.max(0, Math.min(list.length - 1, i))];
        if (!e) return;
        setCursor(e.threadId);
        if (thread) open(e);
      };
      const current = thread ?? cursor;
      const targets = selected.size ? [...selected] : current ? [current] : [];
      switch (ev.key) {
        case "j": case "ArrowDown": ev.preventDefault(); go(at + 1); break;
        case "k": case "ArrowUp": ev.preventDefault(); go(at - 1); break;
        case "Enter": { const e = list[at]; if (e) open(e); break; }
        case "Escape": if (thread) nav({ t: null }); else setSelected(new Set()); break;
        case "c": ev.preventDefault(); setCompose({ mode: "new" }); break;
        case "/": ev.preventDefault(); searchRef.current?.focus(); break;
        case "e": if (!readOnly) void act("archive", targets); break;
        case "#": case "Delete": if (!readOnly) void act("delete", targets); break;
        case "s": {
          const e = list.find((x) => x.threadId === current);
          if (e && !readOnly) void act(e.keywords.$flagged ? "unflag" : "flag", targets);
          break;
        }
        case "u": if (!readOnly) void act("unread", targets); break;
        case "r": case "a": case "f": {
          const e = list.find((x) => x.threadId === current);
          if (e) setCompose({ mode: ev.key === "r" ? "reply" : ev.key === "a" ? "replyAll" : "forward", source: e });
          break;
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [compose, page.emails, cursor, thread, selected, readOnly, act, open, nav]);

  // --- Rendu -------------------------------------------------------------------------------------------------
  if (fatal) {
    return (
      <div className="grid h-full place-items-center p-6">
        <div className="max-w-md rounded-xl border bg-card p-8 text-center">
          <Mail className="mx-auto mb-3 size-8 text-muted-foreground" />
          <p className="font-medium">{t.app.unavailable}</p>
          <p className="mt-1 text-sm text-muted-foreground">{fatal}</p>
          <Button className="mt-4" onClick={() => location.assign(connectUrl())}>{t.app.retry}</Button>
        </div>
      </div>
    );
  }
  if (!session || !accountId) {
    return (
      <div className="grid h-full place-items-center text-muted-foreground">
        <Loader2 className="size-6 animate-spin" />
      </div>
    );
  }

  const sidebar = (
    <Sidebar
      accountUrl={accountUrl}
      accounts={accounts}
      boxes={boxes}
      accountId={accountId}
      mailboxId={q ? null : mailboxId}
      quota={quota}
      readOnly={readOnly}
      onCompose={() => {
        setDrawer(false);
        setCompose({ mode: "new" });
      }}
      onPick={(acc, m) => {
        setDrawer(false);
        setSearch("");
        nav({ a: acc === primary ? null : acc, m, t: null, q: null, f: null });
      }}
      onCreate={async (name) => {
        try {
          await createMailbox(session, accountId, name, null);
          await refreshBoxes([accountId]);
        } catch (e) {
          toast.error((e as Error).message);
        }
      }}
      onRename={async (m, name) => {
        try {
          await renameMailbox(session, accountId, m.id, name);
          await refreshBoxes([accountId]);
        } catch (e) {
          toast.error((e as Error).message);
        }
      }}
      onDelete={async (m) => {
        if (!confirm(t.app.deleteFolderConfirm(m.name))) return;
        try {
          await deleteMailbox(session, accountId, m.id);
          if (mailboxId === m.id) nav({ m: null });
          await refreshBoxes([accountId]);
        } catch (e) {
          toast.error((e as Error).message);
        }
      }}
    />
  );

  const title = q ? t.app.searchTitle(q) : box ? mailboxName(box) : "";
  const selectedList = [...selected];
  return (
    <div className="mx-auto flex h-full max-w-[1800px] min-h-0">
      {/* Barre latérale : fixe sur grand écran, tiroir ailleurs */}
      <aside className="hidden w-60 shrink-0 border-r lg:block">{sidebar}</aside>
      {drawer && (
        <div className="fixed inset-0 z-40 lg:hidden" onClick={() => setDrawer(false)}>
          <div className="absolute inset-0 bg-black/40" />
          <aside className="absolute inset-y-0 left-0 w-[min(18rem,85vw)] border-r bg-background shadow-xl" onClick={(e) => e.stopPropagation()}>{sidebar}</aside>
        </div>
      )}

      {/* Liste */}
      <section className={cn("flex min-h-0 w-full min-w-0 flex-col border-r lg:w-[380px] lg:shrink-0 xl:w-[420px]", thread && "hidden lg:flex")}>
        <div className="shrink-0 border-b px-2 py-2 sm:px-3">
          <div className="flex items-center gap-1.5">
            <Button variant="ghost" size="icon" className="lg:hidden" aria-label={t.app.folders} onClick={() => setDrawer(true)}>
              <Menu />
            </Button>
            <form
              className="relative min-w-0 flex-1"
              onSubmit={(e) => {
                e.preventDefault();
                nav({ q: search.trim() || null, t: null });
              }}
            >
              <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
              <Input ref={searchRef} value={search} onChange={(e) => setSearch(e.target.value)} placeholder={t.app.searchIn(account?.name)}
                className="h-9 pr-8 pl-8" aria-label={t.app.search} type="search" enterKeyHint="search" />
              {q && (
                <button type="button" aria-label={t.app.clearSearch} className="absolute top-1/2 right-2 -translate-y-1/2 rounded p-0.5 text-muted-foreground hover:text-foreground"
                  onClick={() => {
                    setSearch("");
                    nav({ q: null });
                  }}>
                  <X className="size-4" />
                </button>
              )}
            </form>
          </div>
          <div className="mt-2 flex items-center gap-1.5 px-1">
            <h2 className="min-w-0 flex-1 truncate text-sm font-semibold">{title}</h2>
            <div className="flex rounded-md border bg-card p-0.5 text-xs">
              {(["all", "unread", "flagged"] as Filter[]).map((f) => (
                <button key={f} type="button" onClick={() => nav({ f: f === "all" ? null : f, t: null })}
                  className={cn("cursor-pointer rounded px-2 py-0.5", filter === f ? "bg-muted font-medium" : "text-muted-foreground hover:text-foreground")}>
                  {t.app.filters[f]}
                </button>
              ))}
            </div>
            <Button variant="ghost" size="icon" className="size-7" aria-label={t.app.refresh} title={t.app.refresh} onClick={() => {
              void reload(true);
              refreshBoxes().catch(() => {});
            }}>
              <RefreshCw className={cn(loading && "animate-spin")} />
            </Button>
          </div>
          {selected.size > 0 && (
            <div className="mt-2 flex items-center gap-1 rounded-lg bg-primary/10 px-2 py-1 text-xs">
              <button type="button" className="rounded p-1 hover:bg-primary/15" aria-label={t.app.clearSelection} onClick={() => setSelected(new Set())}><X className="size-3.5" /></button>
              <span className="mr-auto font-medium">{t.app.selected(selected.size)}</span>
              {!readOnly && (
                <>
                  <BulkButton icon={MailOpen} label={t.app.markRead} onClick={async () => {
                    const members = await threadMembers(session, accountId, selectedList);
                    await setKeyword(session, accountId, members.map((m) => m.id), "$seen", true);
                    setPage((p) => ({ ...p, emails: p.emails.map((e) => (selected.has(e.threadId) ? { ...e, keywords: { ...e.keywords, $seen: true } } : e)) }));
                    refreshBoxes([accountId]).catch(() => {});
                  }} />
                  <BulkButton icon={Star} label={t.app.flag} onClick={() => act("flag", selectedList)} />
                  {box?.role !== "archive" && <BulkButton icon={Archive} label={t.app.archive} onClick={() => act("archive", selectedList)} />}
                  <BulkButton icon={Ban} label={t.app.spam} onClick={() => act("spam", selectedList)} />
                  <BulkButton icon={Trash2} label={t.app.delete} onClick={() => act("delete", selectedList)} />
                </>
              )}
            </div>
          )}
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto">
          <MessageList
            emails={page.emails}
            threadSizes={page.threadSizes}
            total={page.total}
            box={box}
            selected={selected}
            open={thread}
            cursor={cursor}
            loading={loading || listKey !== key}
            loadingMore={loadingMore}
            onOpen={open}
            onToggle={toggle}
            onToggleAll={() => setSelected((s) => (page.emails.every((e) => s.has(e.threadId)) ? new Set() : new Set(page.emails.map((e) => e.threadId))))}
            onFlag={(e) => act(e.keywords.$flagged ? "unflag" : "flag", [e.threadId])}
            onMore={more}
            empty={q ? t.app.noResults : filter === "unread" ? t.app.noUnread : filter === "flagged" ? t.app.noFlagged : t.app.emptyFolder}
          />
        </div>
        {/* Bouton flottant de rédaction sur mobile */}
        <Button className="fixed right-4 bottom-[max(1rem,env(safe-area-inset-bottom))] z-30 size-14 rounded-full shadow-lg lg:hidden" size="icon" aria-label={t.app.newMessage}
          onClick={() => setCompose({ mode: "new" })}>
          <PenSquare className="size-6" />
        </Button>
      </section>

      {/* Lecture */}
      <main className={cn("min-h-0 min-w-0 flex-1", !thread && "hidden lg:block")}>
        {thread ? (
          <Reader
            key={`${accountId}-${thread}`}
            session={session}
            accountId={accountId}
            threadId={thread}
            version={version}
            boxes={accountBoxes}
            box={box}
            readOnly={readOnly}
            onBack={() => (window.history.length > 1 ? navigate(-1) : nav({ t: null }))}
            onAction={act}
            onMove={move}
            onCompose={startCompose}
            onLoaded={remember}
          />
        ) : (
          <div className="grid h-full place-items-center p-8 text-center text-sm text-muted-foreground">
            <div>
              <Mail className="mx-auto mb-3 size-10 opacity-40" />
              <p>{t.app.pickConversation}</p>
              <p className="mt-4 hidden text-xs xl:block">
                {t.app.shortcuts}{" "}
                {SHORTCUTS.map(([keys, label], i) => (
                  <span key={label}>
                    {i > 0 && " · "}
                    {keys.map((k, j) => <span key={k}>{j > 0 && "/"}<Kbd>{k}</Kbd></span>)} {t.app.keys[label]}
                  </span>
                ))}
              </p>
            </div>
          </div>
        )}
      </main>

      {compose && (
        <Composer
          key={JSON.stringify(compose.mode) + ("source" in compose ? compose.source.id : "")}
          session={session}
          accountId={accountId}
          boxesOf={(id) => boxes[id] ?? []}
          init={compose}
          contacts={[...contacts.current.values()]}
          onClose={() => setCompose(null)}
          onSaved={() => {
            refreshBoxes().catch(() => {});
            if (box?.role === "drafts" || box?.role === "sent") void reload(true);
            setVersion((v) => v + 1);
          }}
        />
      )}
    </div>
  );
}

function Kbd({ children }: { children: React.ReactNode }) {
  return <kbd className="rounded border bg-muted px-1 font-mono text-[10px]">{children}</kbd>;
}

function BulkButton({ icon: Icon, label, onClick }: { icon: React.ComponentType<{ className?: string }>; label: string; onClick: () => unknown }) {
  return (
    <button type="button" aria-label={label} title={label} onClick={() => void onClick()} className="rounded p-1.5 hover:bg-primary/15">
      <Icon className="size-4" />
    </button>
  );
}

function Sidebar({ accountUrl, accounts, boxes, accountId, mailboxId, quota, readOnly, onCompose, onPick, onCreate, onRename, onDelete }: {
  accountUrl: string | null;
  accounts: [string, Session["accounts"][string]][];
  boxes: Record<string, Mailbox[]>;
  accountId: string;
  mailboxId: string | null;
  quota: Quota | null;
  readOnly: boolean;
  onCompose: () => void;
  onPick: (accountId: string, mailboxId: string | null) => void;
  onCreate: (name: string) => void;
  onRename: (m: Mailbox, name: string) => void;
  onDelete: (m: Mailbox) => void;
}) {
  const t = useMailT();
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState("");
  const list = sortMailboxes(boxes[accountId] ?? []);
  return (
    <div className="flex h-full flex-col">
      <div className="p-3">
        <Button className="w-full" onClick={onCompose}><PenSquare /> {t.sidebar.newMessage}</Button>
      </div>
      <nav className="min-h-0 flex-1 overflow-y-auto px-2 pb-3" aria-label={t.sidebar.nav}>
        {accounts.map(([id, acc]) => {
          const current = id === accountId;
          const unread = byRole(boxes[id] ?? [], "inbox")?.unreadEmails ?? 0;
          return (
            <div key={id} className="mb-1">
              <button type="button" onClick={() => onPick(id, null)}
                className={cn("flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-xs font-semibold tracking-wide uppercase",
                  current ? "text-foreground" : "text-muted-foreground hover:text-foreground")}
                title={acc.name}>
                {acc.isPersonal ? <Mail className="size-3.5 shrink-0" /> : <Users className="size-3.5 shrink-0" />}
                <span className="min-w-0 flex-1 truncate normal-case">{acc.name}</span>
                {!current && unread > 0 && <span className="rounded-full bg-primary px-1.5 text-[10px] text-primary-foreground">{unread}</span>}
                {!current && <ChevronRight className="size-3.5 shrink-0" />}
              </button>
              {current && (
                <ul className="mt-0.5 grid gap-0.5">
                  {list.map(({ box: m, depth }) => {
                    const Icon = (m.role && ROLE_ICON[m.role]) || Folder;
                    const count = m.role === "drafts" ? m.totalEmails : m.role === "sent" || m.role === "trash" || m.role === "junk" ? 0 : m.unreadEmails;
                    return (
                      <li key={m.id} className="group relative">
                        <button type="button" onClick={() => onPick(id, m.id)}
                          className={cn("flex w-full items-center gap-2 rounded-md py-1.5 pr-2 text-left text-sm transition-colors",
                            mailboxId === m.id ? "bg-accent font-medium text-accent-foreground" : "text-foreground/80 hover:bg-muted")}
                          style={{ paddingLeft: `${0.5 + depth * 0.9}rem` }}>
                          <Icon className="size-4 shrink-0" />
                          <span className="min-w-0 flex-1 truncate">{mailboxName(m)}</span>
                          {count > 0 && <span className={cn("text-xs tabular-nums", m.unreadEmails && m.role !== "drafts" ? "font-semibold text-primary" : "text-muted-foreground")}>{count}</span>}
                        </button>
                        {!m.role && !readOnly && (
                          <div className="absolute top-1/2 right-1 hidden -translate-y-1/2 gap-0.5 bg-inherit group-hover:flex">
                            <button type="button" className="rounded p-1 text-muted-foreground hover:bg-background hover:text-foreground" aria-label={t.sidebar.rename(m.name)}
                              onClick={() => {
                                const n = prompt(t.sidebar.renamePrompt, m.name)?.trim();
                                if (n && n !== m.name) onRename(m, n);
                              }}>
                              <FilePen className="size-3.5" />
                            </button>
                            <button type="button" className="rounded p-1 text-muted-foreground hover:bg-background hover:text-destructive" aria-label={t.sidebar.delete(m.name)} onClick={() => onDelete(m)}>
                              <Trash2 className="size-3.5" />
                            </button>
                          </div>
                        )}
                      </li>
                    );
                  })}
                  {!readOnly && (
                    <li>
                      {creating ? (
                        <form className="flex items-center gap-1 px-1 py-1" onSubmit={(e) => {
                          e.preventDefault();
                          if (name.trim()) onCreate(name.trim());
                          setName("");
                          setCreating(false);
                        }}>
                          <Input autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder={t.sidebar.folderName} className="h-8 text-sm"
                            onBlur={() => !name.trim() && setCreating(false)} aria-label={t.sidebar.newFolderName} />
                        </form>
                      ) : (
                        <button type="button" onClick={() => setCreating(true)} className="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-sm text-muted-foreground hover:bg-muted hover:text-foreground">
                          <FolderPlus className="size-4" /> {t.sidebar.newFolder}
                        </button>
                      )}
                    </li>
                  )}
                </ul>
              )}
            </div>
          );
        })}
      </nav>
      {quota && quota.hardLimit > 0 && (
        <div className="border-t px-4 py-3 text-xs text-muted-foreground">
          <div className="mb-1 flex justify-between"><span>{t.sidebar.storage}</span><span className="tabular-nums">{bytes(quota.used)} / {bytes(quota.hardLimit)}</span></div>
          <div className="h-1.5 overflow-hidden rounded-full bg-muted">
            <div className={cn("h-full rounded-full", quota.used / quota.hardLimit > 0.9 ? "bg-destructive" : "bg-primary")} style={{ width: `${Math.min(100, (100 * quota.used) / quota.hardLimit)}%` }} />
          </div>
        </div>
      )}
      {accountUrl && (
        <div className="flex items-center gap-1 border-t px-3 py-2 text-[11px] text-muted-foreground">
          <SlidersHorizontal className="size-3" /> {t.sidebar.rules} <a className="underline-offset-2 hover:underline" href={accountUrl} target="_blank" rel="noreferrer">{new URL(accountUrl).host}</a>
        </div>
      )}
    </div>
  );
}
