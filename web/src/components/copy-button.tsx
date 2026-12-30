import { Check, Copy } from "lucide-react";
import { useState } from "react";
import { useT } from "@/lib/i18n";
import { IconButton } from "./ui/button";

export function CopyButton({ value, label, className }: { value: string; label?: string; className?: string }) {
  const t = useT();
  const [done, setDone] = useState(false);
  return (
    <IconButton
      label={done ? t.common.copied : label ?? t.common.copy} className={className}
      onClick={async () => {
        await navigator.clipboard.writeText(value);
        setDone(true);
        setTimeout(() => setDone(false), 1500);
      }}
    >
      {done ? <Check className="text-success-text" /> : <Copy />}
    </IconButton>
  );
}
