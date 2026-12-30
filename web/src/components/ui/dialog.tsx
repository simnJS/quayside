import { useRef } from "react";
import * as D from "@radix-ui/react-dialog";
import { X } from "lucide-react";
import { useT } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import { Button } from "./button";

/** A form starts at its first field, anything else at its first button, never at the cross */
const START = ["[data-body] :is(input:not([type=hidden]), textarea, [role=combobox]):enabled", "[data-body] button:enabled", "[data-footer] button:enabled"];
function start(e: Event) {
  const content = e.target as HTMLElement;
  const first = START.map((s) => content.querySelector<HTMLElement>(s)).find(Boolean);
  if (!first) return;
  e.preventDefault();
  first.focus();
}

/**
 * Every dialog of the hub: centred, or a sheet at the bottom of a phone. The focus stays inside and goes back where it was.
 * `locked`: neither Escape nor a click outside closes it (something shown only once, or work in progress).
 */
export function Dialog({ open, onClose, title, description, size = "md", locked, footer, onOpenAutoFocus, className, children }: {
  open: boolean;
  onClose: () => void;
  title: React.ReactNode;
  description?: React.ReactNode;
  size?: "sm" | "md" | "lg";
  locked?: boolean;
  footer?: React.ReactNode;
  onOpenAutoFocus?: (e: Event) => void;
  className?: string;
  children?: React.ReactNode;
}) {
  const t = useT();
  // What had the focus just before: these dialogs are opened by code, Radix knows no button to go back to
  const opener = useRef<Element | null>(null);
  const hold = (e: Event) => locked && e.preventDefault();
  return (
    <D.Root open={open} onOpenChange={(o) => !o && onClose()}>
      <D.Portal>
        <D.Overlay data-veil="" className="fixed inset-0 z-50 grid items-end justify-items-center overflow-y-auto bg-black/50 data-[state=open]:animate-fade sm:items-center sm:p-6">
          <D.Content
            onEscapeKeyDown={hold} onPointerDownOutside={hold} onInteractOutside={hold}
            onOpenAutoFocus={(e) => {
              opener.current = document.activeElement;
              (onOpenAutoFocus ?? start)(e);
            }}
            onCloseAutoFocus={(e) => {
              e.preventDefault();
              if (opener.current instanceof HTMLElement) opener.current.focus();
            }}
            {...(description ? {} : { "aria-describedby": undefined })}
            className={cn(
              "flex max-h-[92dvh] w-full flex-col rounded-t-xl border bg-popover shadow-dialog outline-none data-[state=open]:animate-dialog sm:max-h-[calc(100dvh-3rem)] sm:rounded-xl",
              size === "sm" ? "sm:max-w-md" : size === "md" ? "sm:max-w-lg" : "sm:max-w-2xl", className,
            )}
          >
            <div className="flex items-start gap-3 px-5 pt-5 pb-4">
              <div className="grid min-w-0 flex-1 gap-1.5">
                <D.Title className="text-base font-semibold break-words">{title}</D.Title>
                {description && <D.Description asChild><div className="text-sm break-words whitespace-pre-line text-muted-foreground">{description}</div></D.Description>}
              </div>
              {/* No tooltip: it would take the first Escape for itself */}
              {!locked && <Button type="button" variant="ghost" size="icon" aria-label={t.common.close} onClick={onClose} className="-mt-1.5 -mr-2"><X /></Button>}
            </div>
            {children && <div data-body="" className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-5 pt-0.5 pb-5">{children}</div>}
            {footer && (
              <div data-footer="" className="flex flex-col-reverse gap-2 rounded-b-xl border-t bg-muted/40 px-5 py-3 pb-[max(0.75rem,env(safe-area-inset-bottom))] sm:flex-row sm:items-center sm:justify-end">
                {footer}
              </div>
            )}
          </D.Content>
        </D.Overlay>
      </D.Portal>
    </D.Root>
  );
}
