import { useId } from "react";
import { Search, X } from "lucide-react";
import { useT } from "@/lib/i18n";
import { cn } from "@/lib/utils";

/** Frame of every field. 16 px text on touch screens: below, iOS zooms in on focus. */
export const fieldClass =
  "h-9 w-full min-w-0 rounded-md border border-input bg-card px-3 text-sm transition-colors outline-none placeholder:text-muted-foreground/80 hover:border-muted-foreground/50 focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/25 disabled:pointer-events-none disabled:opacity-50 aria-invalid:border-destructive pointer-coarse:h-10 pointer-coarse:text-base";

export function Input({ className, ...props }: React.ComponentProps<"input">) {
  return <input className={cn(fieldClass, className)} {...props} />;
}

export function Textarea({ className, ...props }: React.ComponentProps<"textarea">) {
  return <textarea className={cn(fieldClass, "h-auto min-h-20 py-2 leading-relaxed pointer-coarse:h-auto", className)} {...props} />;
}

export function Label({ className, ...props }: React.ComponentProps<"label">) {
  return <label className={cn("text-sm font-medium", className)} {...props} />;
}

/** Label, control, then help or error. `children` receives the id to put on the control. */
export function Field({ label, optional, hint, error, className, children }: {
  label: React.ReactNode; optional?: boolean; hint?: React.ReactNode; error?: React.ReactNode; className?: string; children: (id: string, describedBy: string | undefined) => React.ReactNode;
}) {
  const id = useId();
  const t = useT();
  const help = error ?? hint;
  return (
    <div className={cn("grid min-w-0 content-start gap-1.5", className)}>
      <Label htmlFor={id}>{label}{optional && <span className="font-normal text-muted-foreground"> ({t.common.optional})</span>}</Label>
      {children(id, help ? `${id}-help` : undefined)}
      {help && <p id={`${id}-help`} className={cn("text-xs", error ? "text-destructive-text" : "text-muted-foreground")}>{help}</p>}
    </div>
  );
}

export function SearchInput({ value, onChange, placeholder, className, ref }: {
  value: string; onChange: (v: string) => void; placeholder: string; className?: string; ref?: React.Ref<HTMLInputElement>;
}) {
  const t = useT();
  return (
    <div className={cn("relative", className)}>
      <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
      <Input ref={ref} value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} aria-label={placeholder} className="px-8" enterKeyHint="search" />
      {value && (
        <button type="button" aria-label={t.common.clear} onClick={() => onChange("")} className="absolute top-1/2 right-1.5 grid size-6 -translate-y-1/2 place-items-center rounded-sm text-muted-foreground hover:text-foreground">
          <X className="size-4" />
        </button>
      )}
    </div>
  );
}

export function Checkbox({ className, ...props }: Omit<React.ComponentProps<"input">, "type">) {
  return <input type="checkbox" className={cn("size-4 shrink-0 rounded-sm accent-primary", className)} {...props} />;
}

/** On or off, applied at once (a choice sent later with a form is a Checkbox) */
export function Switch({ checked, onChange, label, disabled, id }: { checked: boolean; onChange: (v: boolean) => void; label?: string; disabled?: boolean; id?: string }) {
  return (
    <button
      type="button" role="switch" id={id} aria-checked={checked} aria-label={label} disabled={disabled} onClick={() => onChange(!checked)}
      className={cn(
        "relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors before:absolute before:-inset-2.5 disabled:opacity-50",
        checked ? "bg-primary" : "bg-muted-foreground/45",
      )}
    >
      <span className={cn("size-4 rounded-full bg-white shadow-sm transition-transform", checked ? "translate-x-[18px]" : "translate-x-0.5")} />
    </button>
  );
}
