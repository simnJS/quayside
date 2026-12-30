import { useEffect, useRef } from "react";
import { Loader2, Paperclip, Star } from "lucide-react";
import type { Email, Mailbox } from "@/lib/jmap";
import { cn } from "@/lib/utils";
import { displayName, shortDate } from "./format";
import { useMailT } from "./i18n";
import { SenderAvatar } from "./sender-avatar";

export function MessageList({ emails, threadSizes, total, box, selected, open, cursor, loading, loadingMore, onOpen, onToggle, onToggleAll, onFlag, onMore, empty }: {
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
  onToggleAll: () => void;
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

  if (loading && emails.length === 0) {
    return (
      <div className="grid place-items-center py-16 text-muted-foreground">
        <Loader2 className="size-5 animate-spin" />
      </div>
    );
  }
  if (emails.length === 0) {
    return <p className="px-6 py-16 text-center text-sm text-muted-foreground">{empty}</p>;
  }
  const allSelected = emails.length > 0 && emails.every((e) => selected.has(e.threadId));
  return (
    <div role="list" aria-label={t.list.conversations}>
      <label className="sr-only">
        <input type="checkbox" checked={allSelected} onChange={onToggleAll} /> {t.list.selectAll}
      </label>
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
              "group relative flex cursor-pointer gap-3 border-b px-3 py-2.5 text-sm transition-colors sm:px-4",
              open === e.threadId ? "bg-accent/70" : isSelected ? "bg-primary/10" : "hover:bg-muted/60",
              cursor === e.threadId && "ring-2 ring-primary/50 ring-inset",
            )}
            onClick={() => onOpen(e)}
          >
            {unread && <span className="absolute top-1/2 left-1 size-1.5 -translate-y-1/2 rounded-full bg-primary" aria-label={t.list.unread} />}
            <button
              type="button"
              aria-label={isSelected ? t.list.deselect : t.list.select}
              className="relative shrink-0 self-start"
              onClick={(ev) => {
                ev.stopPropagation();
                onToggle(e.threadId, ev.shiftKey);
              }}
            >
              <SenderAvatar address={who} className={cn("transition", isSelected && "opacity-0")} />
              <span className={cn("absolute inset-0 grid place-items-center rounded-full border-2 border-primary bg-primary/15 text-primary transition",
                isSelected ? "opacity-100" : "opacity-0 group-hover:opacity-100 group-hover:bg-card")}>
                {isSelected && <span className="size-2.5 rounded-sm bg-primary" />}
              </span>
            </button>
            <div className="min-w-0 flex-1">
              <div className="flex items-baseline gap-2">
                <span className={cn("min-w-0 flex-1 truncate", unread ? "font-semibold text-foreground" : "text-foreground/85")}>
                  {showTo ? t.list.to(displayName(who)) : displayName(who)}
                  {size > 1 && <span className="ml-1.5 text-xs font-normal text-muted-foreground">{size}</span>}
                </span>
                <time className={cn("shrink-0 text-xs", unread ? "font-medium text-primary" : "text-muted-foreground")} dateTime={e.receivedAt}>
                  {shortDate(e.receivedAt)}
                </time>
              </div>
              <div className="flex items-center gap-1.5">
                <span className={cn("min-w-0 flex-1 truncate", unread ? "font-medium" : "text-foreground/80")}>{e.subject || t.list.noSubject}</span>
                {e.hasAttachment && <Paperclip className="size-3.5 shrink-0 text-muted-foreground" aria-label={t.list.attachment} />}
                <button
                  type="button"
                  aria-label={flagged ? t.list.unflag : t.list.flag}
                  className={cn("shrink-0 rounded p-0.5 transition", flagged ? "text-warning" : "text-muted-foreground/60 opacity-0 group-hover:opacity-100 hover:text-warning")}
                  onClick={(ev) => {
                    ev.stopPropagation();
                    onFlag(e);
                  }}
                >
                  <Star className={cn("size-3.5", flagged && "fill-current")} />
                </button>
              </div>
              <p className="truncate text-xs text-muted-foreground">{e.preview}</p>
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
