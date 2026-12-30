import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { toast } from "sonner";
import * as Drawer from "@radix-ui/react-dialog";
import {
  Archive, ExternalLink, Folder, FolderPlus, Mail, MailOpen, Menu, MessagesSquare, Pencil, PenSquare, RefreshCw, ShieldAlert, Star, Trash2, Users, X,
} from "lucide-react";
import { NeedConnect, connectUrl, getSession, listen, reconnect, type Address, type Email, type Mailbox, type Session } from "@/lib/jmap";
import { ask } from "@/components/ask";
import { Button, IconButton } from "@/components/ui/button";
import { Checkbox, SearchInput } from "@/components/ui/input";
import { MenuItem, MoreMenu } from "@/components/ui/menu";
import { EmptyState, Kbd, Progress, Skeleton } from "@/components/ui/states";
import { Segmented } from "@/components/ui/tabs";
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
import { ListSkeleton, MessageList } from "./message-list";
import { Reader, type ReplyMode, type ThreadAction } from "./reader";
import { ROLE_ICON } from "./role-icon";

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
            const m = mailMessages().app;
            if (!(await ask.confirm({ title: m.deleteForeverTitle(threadIds.length), text: m.deleteForeverText, action: m.deleteForever, danger: true }))) return;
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
      if (compose || ev.ctrlKey || ev.metaKey || ev.altKey || target.closest("input,textarea,select,[contenteditable=true],[role=dialog],[role=menu],[role=listbox]")) return;
      // The arrows of a group of choices, such as the filter of the list, are its own; the letters stay shortcuts there
      if (/^(Arrow|Home$|End$)/.test(ev.key) && target.closest("[role=radiogroup]")) return;
      // Enter on a focused button or link is its own
      if (ev.key === "Enter" && target.closest("button,a")) return;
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
      <EmptyState icon={Mail} title={t.app.unavailable} hint={fatal} className="py-28" action={<Button variant="outline" onClick={() => location.assign(connectUrl())}>{t.app.retry}</Button>} />
    );
  }
  const columns = "mx-auto flex h-full max-w-[1800px] min-h-0";
  const aside = "hidden w-60 shrink-0 border-r lg:block";
  const listColumn = "relative flex min-h-0 w-full min-w-0 flex-col border-r lg:w-[380px] lg:shrink-0 xl:w-[420px]";
  if (!session || !accountId) {
    return (
      <div className={columns}>
        <aside className={cn(aside, "p-3")}>
          <Skeleton className="h-9 rounded-md" />
          <div className="mt-6 grid gap-5 px-2">{[60, 45, 50, 40, 55].map((n, i) => <span key={i} style={{ width: `${n}%` }}><Skeleton className="h-3.5" /></span>)}</div>
        </aside>
        <section className={listColumn}>
          <div className="grid h-25 shrink-0 content-start gap-3 border-b p-3"><Skeleton className="h-9 rounded-md" /><Skeleton className="h-5 w-32" /></div>
          <div className="min-h-0 flex-1 overflow-hidden"><ListSkeleton /></div>
        </section>
      </div>
    );
  }

  const attempt = async (fn: () => Promise<unknown>) => {
    try {
      await fn();
      await refreshBoxes([accountId]);
    } catch (e) {
      toast.error((e as Error).message);
    }
  };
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
      onCreate={(name) => attempt(() => createMailbox(session, accountId, name, null))}
      onRename={(m, name) => attempt(() => renameMailbox(session, accountId, m.id, name))}
      onDelete={async (m) => {
        if (!(await ask.confirm({ title: t.app.deleteFolderTitle(m.name), text: t.app.deleteFolderText, action: t.sidebar.delete, danger: true }))) return;
        void attempt(async () => {
          await deleteMailbox(session, accountId, m.id);
          if (mailboxId === m.id) nav({ m: null });
        });
      }}
    />
  );

  const title = q ? t.app.searchTitle(q) : box ? mailboxName(box) : "";
  const selectedList = [...selected];
  const allSelected = page.emails.length > 0 && page.emails.every((e) => selected.has(e.threadId));
  return (
    <div className={columns}>
      {/* Barre latérale : fixe sur grand écran, tiroir ailleurs */}
      <aside className={aside}>{sidebar}</aside>
      <Drawer.Root open={drawer} onOpenChange={setDrawer}>
        <Drawer.Portal>
          <Drawer.Overlay data-veil="" className="fixed inset-0 z-50 bg-black/50 data-[state=open]:animate-fade lg:hidden" />
          <Drawer.Content aria-describedby={undefined} className="fixed inset-y-0 left-0 z-50 w-[min(18rem,85vw)] border-r bg-background shadow-dialog outline-none data-[state=open]:animate-fade lg:hidden">
            <Drawer.Title className="sr-only">{t.app.folders}</Drawer.Title>
            {sidebar}
          </Drawer.Content>
        </Drawer.Portal>
      </Drawer.Root>

      {/* Liste */}
      <section className={cn(listColumn, thread && "max-lg:hidden")}>
        <div className="grid shrink-0 gap-2 border-b p-3">
          <div className="flex items-center gap-1.5">
            <IconButton label={t.app.folders} className="-ml-1 size-9 lg:hidden" onClick={() => setDrawer(true)}><Menu /></IconButton>
            <form
              role="search" className="min-w-0 flex-1"
              onSubmit={(e) => {
                e.preventDefault();
                nav({ q: search.trim() || null, t: null });
              }}
            >
              <SearchInput
                ref={searchRef} value={search} placeholder={t.app.searchIn(account?.name)}
                onChange={(v) => {
                  setSearch(v);
                  if (!v && q) nav({ q: null });
                }}
              />
            </form>
          </div>
          {/* The actions on a selection take the place of the title: nothing moves below */}
          {selected.size > 0 ? (
            <div className="flex h-9 items-center gap-0.5 pointer-coarse:h-10">
              <label className="mr-auto flex min-w-0 items-center gap-2.5 pl-1 font-medium">
                <Checkbox checked={allSelected} aria-label={t.list.selectAll} onChange={() => setSelected(allSelected ? new Set() : new Set(page.emails.map((e) => e.threadId)))} />
                <span className="truncate">{t.app.selected(selected.size)}</span>
              </label>
              {!readOnly && (
                <>
                  {box?.role !== "archive" && <IconButton label={t.app.archive} onClick={() => act("archive", selectedList)}><Archive /></IconButton>}
                  <IconButton label={t.app.delete} onClick={() => act("delete", selectedList)}><Trash2 /></IconButton>
                  <IconButton label={t.app.markRead} onClick={async () => {
                    const members = await threadMembers(session, accountId, selectedList);
                    await setKeyword(session, accountId, members.map((m) => m.id), "$seen", true);
                    setPage((p) => ({ ...p, emails: p.emails.map((e) => (selected.has(e.threadId) ? { ...e, keywords: { ...e.keywords, $seen: true } } : e)) }));
                    refreshBoxes([accountId]).catch(() => {});
                  }}><MailOpen /></IconButton>
                  <MoreMenu label={t.reader.more}>
                    <MenuItem icon={Star} onSelect={() => act("flag", selectedList)}>{t.app.flag}</MenuItem>
                    <MenuItem icon={ShieldAlert} onSelect={() => act("spam", selectedList)}>{t.reader.reportSpam}</MenuItem>
                  </MoreMenu>
                </>
              )}
              <IconButton label={t.app.clearSelection} onClick={() => setSelected(new Set())}><X /></IconButton>
            </div>
          ) : (
            <div className="flex h-9 items-center gap-1 pl-1 pointer-coarse:h-10">
              <h1 className="min-w-0 flex-1 truncate text-base font-semibold" title={title}>{title}</h1>
              <Segmented label={t.app.filter} value={filter} onChange={(f) => nav({ f: f === "all" ? null : f, t: null })} className="h-8"
                items={(["all", "unread", "flagged"] as const).map((f) => ({ value: f, label: t.app.filters[f] }))} />
              <IconButton label={t.app.refresh} onClick={() => {
                void reload(true);
                refreshBoxes().catch(() => {});
              }}>
                <RefreshCw className={cn(loading && "animate-spin")} />
              </IconButton>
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
            onFlag={(e) => act(e.keywords.$flagged ? "unflag" : "flag", [e.threadId])}
            onMore={more}
            empty={q ? t.app.noResults : filter === "unread" ? t.app.noUnread : filter === "flagged" ? t.app.noFlagged : t.app.emptyFolder}
          />
        </div>
        {/* Bouton flottant de rédaction sur mobile */}
        <Button size="icon" className="absolute right-4 bottom-[max(1rem,env(safe-area-inset-bottom))] z-10 size-14 rounded-full shadow-pop pointer-coarse:size-14 lg:hidden [&_svg]:size-5" variant="default" aria-label={t.app.newMessage}
          onClick={() => setCompose({ mode: "new" })}>
          <PenSquare />
        </Button>
      </section>

      {/* Lecture */}
      <main className={cn("min-h-0 min-w-0 flex-1", !thread && "max-lg:hidden")}>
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
          <div className="grid h-full content-center justify-items-center p-8 text-center text-muted-foreground">
            <MessagesSquare className="mb-3 size-6" />
            <p className="font-medium text-foreground">{t.app.pickConversation}</p>
            <div className="mt-8 hidden w-80 text-left xl:block pointer-coarse:hidden">
              <h2 className="mb-2 text-xs font-medium">{t.app.shortcuts}</h2>
              <ul className="divide-y border-y">
                {SHORTCUTS.map(([keys, label]) => (
                  <li key={label} className="flex h-8 items-center justify-between">{t.app.keys[label]}<span className="flex gap-1">{keys.map((k) => <Kbd key={k}>{k}</Kbd>)}</span></li>
                ))}
              </ul>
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
  const list = sortMailboxes(boxes[accountId] ?? []);
  const full = quota && quota.hardLimit > 0 ? (100 * quota.used) / quota.hardLimit : null;
  const row = "flex h-8 w-full items-center gap-2.5 rounded-md pr-2 text-left transition-colors pointer-coarse:h-10 [&>svg]:size-4 [&>svg]:shrink-0";
  return (
    <div className="flex h-full flex-col">
      <div className="p-3"><Button className="w-full" onClick={onCompose}><PenSquare /> {t.sidebar.newMessage}</Button></div>
      <nav className="min-h-0 flex-1 overflow-y-auto px-3 pb-3" aria-label={t.sidebar.nav}>
        {accounts.map(([id, acc]) => {
          const current = id === accountId;
          const unread = byRole(boxes[id] ?? [], "inbox")?.unreadEmails ?? 0;
          return (
            <div key={id} className="mb-2">
              {accounts.length > 1 && (
                <button type="button" onClick={() => onPick(id, null)} aria-expanded={current} title={acc.name}
                  className={cn(row, "pl-2", current ? "font-medium" : "text-muted-foreground hover:bg-muted/60 hover:text-foreground")}>
                  {acc.isPersonal ? <Mail /> : <Users />}
                  <span className="min-w-0 flex-1 truncate">{acc.name}</span>
                  {!current && unread > 0 && <span className="text-xs font-semibold text-link tabular-nums">{unread}</span>}
                </button>
              )}
              {current && (
                <ul className="grid gap-0.5">
                  {list.map(({ box: m, depth }) => {
                    const Icon = (m.role && ROLE_ICON[m.role]) || Folder;
                    const count = m.role === "drafts" ? m.totalEmails : m.role === "sent" || m.role === "trash" || m.role === "junk" ? 0 : m.unreadEmails;
                    const own = !m.role && !readOnly;
                    return (
                      <li key={m.id} className="group relative">
                        <button type="button" onClick={() => onPick(id, m.id)} aria-current={mailboxId === m.id ? "page" : undefined}
                          className={cn(row, mailboxId === m.id ? "bg-accent font-medium text-accent-foreground" : "text-muted-foreground hover:bg-muted/60 hover:text-foreground", own && "pointer-coarse:pr-11")}
                          style={{ paddingLeft: `${0.5 + depth}rem` }}>
                          <Icon />
                          <span className="min-w-0 flex-1 truncate">{mailboxName(m)}</span>
                          {count > 0 && <span className={cn("text-xs tabular-nums", m.unreadEmails && m.role !== "drafts" ? "font-semibold text-link" : "text-muted-foreground", own && "group-focus-within:invisible group-hover:invisible pointer-coarse:visible!")}>{count}</span>}
                        </button>
                        {own && (
                          <span className="absolute inset-y-0 right-0.5 flex items-center opacity-0 group-focus-within:opacity-100 group-hover:opacity-100 has-data-[state=open]:opacity-100 pointer-coarse:opacity-100">
                            <MoreMenu label={t.sidebar.actionsFor(m.name)} className="size-7">
                              <MenuItem icon={Pencil} onSelect={async () => {
                                const name = await ask.text({ title: t.sidebar.renameTitle(m.name), label: t.sidebar.folderName, value: m.name, action: t.sidebar.rename });
                                if (name) onRename(m, name);
                              }}>{t.sidebar.rename}</MenuItem>
                              <MenuItem icon={Trash2} danger onSelect={() => onDelete(m)}>{t.sidebar.delete}</MenuItem>
                            </MoreMenu>
                          </span>
                        )}
                      </li>
                    );
                  })}
                  {!readOnly && (
                    <li>
                      <button type="button" className={cn(row, "pl-2 text-muted-foreground hover:bg-muted/60 hover:text-foreground")} onClick={async () => {
                        const name = await ask.text({ title: t.sidebar.newFolder, label: t.sidebar.folderName, action: t.sidebar.create });
                        if (name) onCreate(name);
                      }}>
                        <FolderPlus /> {t.sidebar.newFolder}
                      </button>
                    </li>
                  )}
                </ul>
              )}
            </div>
          );
        })}
      </nav>
      {(full !== null || accountUrl) && (
        <div className="grid gap-3 border-t px-5 py-3.5 text-xs text-muted-foreground">
          {full !== null && (
            <div>
              <Progress value={full} tone={full > 90 ? "danger" : "accent"} label={t.sidebar.storage} />
              <p className="mt-1.5 tabular-nums">{t.sidebar.used(bytes(quota!.used), bytes(quota!.hardLimit))}</p>
            </div>
          )}
          {accountUrl && (
            <a className="flex items-center gap-1.5 rounded-sm underline-offset-3 hover:text-foreground hover:underline" href={accountUrl} target="_blank" rel="noreferrer" title={new URL(accountUrl).host}>
              {t.sidebar.rules} <ExternalLink className="size-3.5" />
            </a>
          )}
        </div>
      )}
    </div>
  );
}
