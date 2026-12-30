import { createContext, useContext, useRef } from "react";
import * as M from "@radix-ui/react-dropdown-menu";
import { Check, ChevronRight, MoreHorizontal } from "lucide-react";
import { cn } from "@/lib/utils";
import { Button } from "./button";

export const popup = "z-[60] overflow-y-auto rounded-lg border bg-popover p-1 text-sm shadow-pop outline-none data-[state=open]:animate-pop";
export const popupItem =
  "relative flex min-h-8 w-full items-center gap-2.5 rounded-sm px-2 py-1 text-left outline-none select-none pointer-coarse:min-h-10 data-[disabled]:pointer-events-none data-[disabled]:opacity-50 data-[highlighted]:bg-muted [&>svg]:size-4 [&>svg]:shrink-0 [&>svg]:text-muted-foreground";

export const Menu = M.Root;
export const MenuTrigger = M.Trigger;

/** What a chosen item does waits until the menu is closed and its button has the focus again: a dialog it opens then
 *  takes the focus from there, and gives it back there */
const Later = createContext<{ current: (() => void) | null }>({ current: null });

export function MenuContent({ className, align = "end", children, ...props }: M.DropdownMenuContentProps) {
  const later = useRef<(() => void) | null>(null);
  return (
    <M.Portal>
      <M.Content
        align={align} sideOffset={6} collisionPadding={8} loop
        className={cn(popup, "max-h-(--radix-dropdown-menu-content-available-height) min-w-48 max-w-80", className)}
        onCloseAutoFocus={() => {
          const run = later.current;
          later.current = null;
          if (run) queueMicrotask(run);
        }}
        {...props}
      >
        <Later.Provider value={later}>{children}</Later.Provider>
      </M.Content>
    </M.Portal>
  );
}

type ItemProps = Omit<M.DropdownMenuItemProps, "onSelect"> & { onSelect?: () => void; icon?: React.ComponentType<{ className?: string }>; danger?: boolean };

export function MenuItem({ icon: Icon, danger, className, children, asChild, onSelect, ...props }: ItemProps) {
  const later = useContext(Later);
  const cls = cn(popupItem, danger && "text-destructive-text data-[highlighted]:bg-destructive-soft [&>svg]:text-destructive-text", className);
  if (asChild) return <M.Item asChild className={cls} {...props}>{children}</M.Item>;
  return <M.Item className={cls} onSelect={() => { later.current = onSelect ?? null; }} {...props}>{Icon && <Icon />}{children}</M.Item>;
}

export function MenuSeparator() {
  return <M.Separator className="-mx-1 my-1 h-px bg-border" />;
}

export function MenuLabel({ className, ...props }: M.DropdownMenuLabelProps) {
  return <M.Label className={cn("px-2 py-1.5 text-xs text-muted-foreground", className)} {...props} />;
}

/** One value among a few, in a menu (theme, language) */
export function MenuChoice<T extends string>({ value, onChange, options }: { value: T; onChange: (v: T) => void; options: { value: T; label: string; lang?: string }[] }) {
  return (
    <M.RadioGroup value={value} onValueChange={(v) => onChange(v as T)}>
      {options.map((o) => (
        <M.RadioItem key={o.value} value={o.value} lang={o.lang} className={popupItem}>
          {o.label}
          <M.ItemIndicator className="ml-auto"><Check className="size-4 text-link" /></M.ItemIndicator>
        </M.RadioItem>
      ))}
    </M.RadioGroup>
  );
}

export function SubMenu({ icon: Icon, label, value, children }: { icon?: React.ComponentType<{ className?: string }>; label: string; value?: string; children: React.ReactNode }) {
  return (
    <M.Sub>
      <M.SubTrigger className={cn(popupItem, "data-[state=open]:bg-muted")}>
        {Icon && <Icon />}{label}
        <span className="ml-auto pl-4 text-xs text-muted-foreground">{value}</span>
        <ChevronRight className="-mr-1" />
      </M.SubTrigger>
      <M.Portal>
        <M.SubContent sideOffset={4} collisionPadding={8} className={cn(popup, "min-w-40")}>{children}</M.SubContent>
      </M.Portal>
    </M.Sub>
  );
}

/** The "…" of a row or a card: every action that is not worth a button of its own */
export function MoreMenu({ label, disabled, loading, className, children }: { label: string; disabled?: boolean; loading?: boolean; className?: string; children: React.ReactNode }) {
  return (
    <Menu modal={false}>
      <MenuTrigger asChild>
        <Button type="button" variant="ghost" size="icon" aria-label={label} disabled={disabled} loading={loading} className={cn("data-[state=open]:bg-muted data-[state=open]:text-foreground", className)}>
          <MoreHorizontal />
        </Button>
      </MenuTrigger>
      <MenuContent>{children}</MenuContent>
    </Menu>
  );
}
