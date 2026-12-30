import * as S from "@radix-ui/react-select";
import { Check, ChevronDown } from "lucide-react";
import { cn } from "@/lib/utils";
import { popup, popupItem } from "./menu";
import { fieldClass } from "./input";

export type Option = { value: string; label: string; disabled?: boolean; indent?: number };

// Radix keeps the empty string for "nothing chosen"
const EMPTY = "__empty";

/** Choice of one value in a list. An option may have an empty value ("All services"). */
export function Select({ value, onChange, options, placeholder, className, id, disabled, size = "default", bare, ...aria }: {
  value: string;
  onChange: (value: string) => void;
  options: Option[];
  placeholder?: string;
  className?: string;
  id?: string;
  disabled?: boolean;
  size?: "default" | "sm";
  /** Without a frame, inside a composed field */
  bare?: boolean;
  "aria-label"?: string;
  "aria-labelledby"?: string;
}) {
  const known = options.some((o) => o.value === value);
  return (
    <S.Root value={known ? value || EMPTY : ""} onValueChange={(v) => onChange(v === EMPTY ? "" : v)} disabled={disabled}>
      <S.Trigger
        id={id} {...aria}
        className={cn(
          bare ? "h-8 min-w-0 rounded-sm px-1.5 text-sm hover:bg-muted" : fieldClass,
          "flex items-center justify-between gap-2 text-left data-[placeholder]:text-muted-foreground",
          !bare && size === "sm" && "h-8 pointer-coarse:h-10", className,
        )}
      >
        <span className="min-w-0 truncate"><S.Value placeholder={placeholder} /></span>
        <S.Icon asChild><ChevronDown className="size-4 shrink-0 text-muted-foreground" /></S.Icon>
      </S.Trigger>
      <S.Portal>
        <S.Content
          position="popper" sideOffset={6} collisionPadding={8}
          className={cn(popup, "max-h-[min(20rem,var(--radix-select-content-available-height))] min-w-(--radix-select-trigger-width) max-w-[calc(100vw-1rem)]")}
        >
          <S.Viewport>
            {options.map((o) => (
              <S.Item key={o.value} value={o.value || EMPTY} disabled={o.disabled} className={cn(popupItem, "pr-8")} style={o.indent ? { paddingLeft: `${o.indent * 0.9 + 0.5}rem` } : undefined}>
                <span className="truncate"><S.ItemText>{o.label}</S.ItemText></span>
                <S.ItemIndicator className="absolute right-2"><Check className="size-4 text-link" /></S.ItemIndicator>
              </S.Item>
            ))}
          </S.Viewport>
        </S.Content>
      </S.Portal>
    </S.Root>
  );
}
