import { useRef } from "react";
import { cn } from "@/lib/utils";

type Item<T extends string> = { value: T; label: React.ReactNode; hint?: string; icon?: React.ComponentType<{ className?: string }>; count?: number };

/** Arrow keys, Home and End move between the items of a group and choose */
function useArrows<T extends string>(items: Item<T>[], value: T, onChange: (v: T) => void) {
  const box = useRef<HTMLDivElement>(null);
  const onKeyDown = (e: React.KeyboardEvent) => {
    const at = items.findIndex((i) => i.value === value);
    const to = { ArrowRight: at + 1, ArrowDown: at + 1, ArrowLeft: at - 1, ArrowUp: at - 1, Home: 0, End: items.length - 1 }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    const next = (to + items.length) % items.length;
    onChange(items[next].value);
    box.current?.querySelectorAll<HTMLElement>("[role=tab],[role=radio]")[next]?.focus();
  };
  return { ref: box, onKeyDown };
}

/** Look of a tab, shared with the links of the admin navigation on small screens */
export const tabClass = (active: boolean) =>
  cn(
    "relative flex h-10 shrink-0 items-center gap-2 px-3 text-sm whitespace-nowrap transition-colors outline-offset-[-2px] [&>svg]:size-4",
    active ? "font-medium text-foreground after:absolute after:inset-x-2 after:-bottom-px after:h-0.5 after:rounded-full after:bg-primary" : "text-muted-foreground hover:text-foreground",
  );

/** Parts of a page, one at a time. `id` links each tab to its panel (`<TabPanel>`). */
export function Tabs<T extends string>({ id, items, value, onChange, label, className }: {
  id: string; items: Item<T>[]; value: T; onChange: (v: T) => void; label: string; className?: string;
}) {
  return (
    <div role="tablist" aria-label={label} {...useArrows(items, value, onChange)} className={cn("flex overflow-x-auto border-b [scrollbar-width:none]", className)}>
      {items.map(({ value: v, label: l, icon: Icon }) => (
        <button key={v} type="button" role="tab" id={`${id}-${v}`} aria-controls={v === value ? `${id}-panel-${v}` : undefined} aria-selected={v === value} tabIndex={v === value ? 0 : -1} onClick={() => onChange(v)} className={tabClass(v === value)}>
          {Icon && <Icon />}{l}
        </button>
      ))}
    </div>
  );
}

/** `hidden`: kept mounted while another tab is open, so that what was typed there is not lost */
export function TabPanel({ id, value, hidden, children }: { id: string; value: string; hidden?: boolean; children: React.ReactNode }) {
  return <div role="tabpanel" id={`${id}-panel-${value}`} aria-labelledby={`${id}-${value}`} hidden={hidden}>{children}</div>;
}

/** One value among two to four, all visible: filter, range, mode */
export function Segmented<T extends string>({ items, value, onChange, label, disabled, className }: {
  items: Item<T>[]; value: T; onChange: (v: T) => void; label: string; disabled?: boolean; className?: string;
}) {
  return (
    <div role="radiogroup" aria-label={label} {...useArrows(items, value, onChange)} className={cn("inline-flex h-9 rounded-md bg-muted p-0.5 pointer-coarse:h-10", className)}>
      {items.map(({ value: v, label: l, hint, icon: Icon, count }) => (
        <button
          key={v} type="button" role="radio" aria-checked={v === value} tabIndex={v === value ? 0 : -1} title={hint} disabled={disabled} onClick={() => onChange(v)}
          className={cn(
            "hit inline-flex flex-1 items-center justify-center gap-1.5 rounded-sm px-2.5 text-sm whitespace-nowrap transition-colors disabled:opacity-60 [&>svg]:size-3.5",
            v === value ? "bg-card font-medium shadow-xs dark:bg-input/70" : "text-muted-foreground hover:text-foreground",
          )}
        >
          {Icon && <Icon />}{l}
          {count !== undefined && <span className="text-xs font-normal text-muted-foreground tabular-nums">{count}</span>}
        </button>
      ))}
    </div>
  );
}
