import { useEffect, useRef } from "react";
import { Check, Loader2, MailX, Paperclip, Star } from "lucide-react";
import { EmptyState, Skeleton } from "@/components/ui/states";
import type { Email, Mailbox } from "@/lib/jmap";
import { cn } from "@/lib/utils";
import { displayName, shortDate } from "./format";
import { useMailT } from "./i18n";
import { SenderAvatar } from "./sender-avatar";

/** Rows of the list before they arrive, at their size */
export function ListSkeleton() {
  return (
    <div role="status" aria-label={useMailT().app.loading}>
      {[70, 50, 85, 60, 75, 45, 80, 65].map((n, i) => (
        <div key={i} className="flex gap-3 border-b px-4 py-3">
          <Skeleton className="size-9 shrink-0 rounded-full" />
          <div className="grid flex-1 gap-2 py-0.5">
            <Skeleton className="h-3.5 w-32" />
            <div style={{ width: `${n}%` }}><Skeleton className="h-3.5" /></div>
            <Skeleton className="h-3 w-full" />
          </div>
        </div>
      ))}
    </div>
  );
}

export function MessageList({ emails, threadSizes, total, box, selected, open, cursor, loading, loadingMore, onOpen, onToggle, onFlag, onMore, empty }: {
  emails: Email[];
  threadSizes: Record<string, number>;
  total: number;
  box: Mailbox | null;
  selected: Set<string>;
  open: string | null;
  cursor: string | null;
  loading: boolean;
  loadingMore: boolean;
  onOpen: (e: Email) => void;
  onToggle: (threadId: string, range: boolean) => void;
  onFlag: (e: Email) => void;
  onMore: () => void;
  empty: string;
}) {
  const t = useMailT();
  const sentinel = useRef<HTMLDivElement>(null);
  const showTo = box?.role === "sent" || box?.role === "drafts";

  // Défilement infini : la page suivante quand le bas de liste approche
  useEffect(() => {
    const el = sentinel.current;
    if (!el || emails.length >= total) return;
    const io = new IntersectionObserver((entries) => entries.some((e) => e.isIntersecting) && onMore(), { rootMargin: "400px" });
    io.observe(el);
    return () => io.disconnect();
  }, [emails.length, total, onMore]);

  // La ligne sous le curseur clavier reste visible
  useEffect(() => {
    if (!cursor) return;
    document.querySelector(`[data-thread="${CSS.escape(cursor)}"]`)?.scrollIntoView({ block: "nearest" });
  }, [cursor]);

  if (loading && emails.length === 0) return <ListSkeleton />;
  if (emails.length === 0) return <EmptyState icon={MailX} title={empty} className="py-20" />;
  return (
    <div role="list" aria-label={t.list.conversations}>
      {emails.map((e) => {
        const unread = !e.keywords.$seen;
        const flagged = !!e.keywords.$flagged;
        const who = showTo ? e.to?.[0] : e.from?.[0];
        const size = threadSizes[e.threadId] ?? 1;
        const isSelected = selected.has(e.threadId);
        return (
          <div
            key={e.id}
            role="listitem"
            data-thread={e.threadId}
            className={cn(
              "group relative flex cursor-pointer gap-3 border-b px-4 py-3 transition-colors",
              open === e.threadId || isSelected ? "bg-accent" : "hover:bg-muted/50",
              cursor === e.threadId && "ring-2 ring-ring/60 ring-inset",
            )}
            onClick={() => onOpen(e)}
          >
            {unread && <span role="img" className="absolute top-1/2 left-1.5 size-1.5 -translate-y-1/2 rounded-full bg-series-1" aria-label={t.list.unread} />}
            <button
              type="button"
              aria-label={isSelected ? t.list.deselect : t.list.select}
              aria-pressed={isSelected}
              className="relative shrink-0 self-start rounded-full before:absolute before:-inset-1"
              onClick={(ev) => {
                ev.stopPropagation();
                onToggle(e.threadId, ev.shiftKey);
              }}
            >
              <SenderAvatar address={who} />
              <span className={cn("absolute inset-0 grid place-items-center rounded-full border-2",
                isSelected ? "border-primary bg-primary text-primary-foreground" : "border-input bg-card text-muted-foreground opacity-0 group-hover:opacity-100 pointer-coarse:hidden")}>
                <Check className="size-4" />
              </span>
            </button>
            <div className="min-w-0 flex-1">
              <div className="flex items-baseline gap-2">
                <span className={cn("min-w-0 flex-1 truncate", unread && "font-semibold")}>
                  {showTo ? t.list.to(displayName(who)) : displayName(who)}
                  {size > 1 && <span className="ml-1.5 text-xs font-normal text-muted-foreground">{size}</span>}
                </span>
                <time className={cn("shrink-0 text-xs", unread ? "font-medium text-link" : "text-muted-foreground")} dateTime={e.receivedAt}>
                  {shortDate(e.receivedAt)}
                </time>
              </div>
              <div className="flex items-center gap-2">
                {/* The way in for the keyboard: its click reaches the row */}
                <button type="button" className={cn("min-w-0 flex-1 truncate rounded-sm text-left", unread && "font-medium")}>{e.subject || t.list.noSubject}</button>
                {e.hasAttachment && <Paperclip className="size-3.5 shrink-0 text-muted-foreground" aria-label={t.list.attachment} />}
                <button
                  type="button"
                  aria-label={flagged ? t.list.unflag : t.list.flag}
                  className={cn("relative shrink-0 rounded-sm before:absolute before:-inset-2 pointer-coarse:before:-inset-3", flagged ? "text-warning" : "text-muted-foreground opacity-0 group-hover:opacity-100 focus-visible:opacity-100 pointer-coarse:opacity-100")}
                  onClick={(ev) => {
                    ev.stopPropagation();
                    onFlag(e);
                  }}
                >
                  <Star className={cn("size-4", flagged && "fill-current")} />
                </button>
              </div>
              <p className="truncate text-muted-foreground">{e.preview}</p>
            </div>
          </div>
        );
      })}
      <div ref={sentinel} className="grid h-14 place-items-center text-xs text-muted-foreground">
        {loadingMore ? <Loader2 className="size-4 animate-spin" /> : emails.length >= total ? t.list.count(total) : null}
      </div>
    </div>
  );
}
