import { Check, Copy } from "lucide-react";
import { useState } from "react";
import { useT } from "@/lib/i18n";
import { cn } from "@/lib/utils";

export function CopyButton({ value, className }: { value: string; className?: string }) {
  const t = useT();
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      aria-label={t.common.copy}
      className={cn("inline-flex cursor-pointer rounded p-0.5 text-muted-foreground hover:text-foreground [&_svg]:size-3.5", className)}
      onClick={async (e) => {
        e.preventDefault();
        await navigator.clipboard.writeText(value);
        setDone(true);
        setTimeout(() => setDone(false), 1200);
      }}
    >
      {done ? <Check className="text-success" /> : <Copy />}
    </button>
  );
}
