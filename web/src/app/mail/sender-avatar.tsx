import type { Address } from "@/lib/jmap";
import { cn } from "@/lib/utils";
import { hue, initials } from "./format";

/** Avatar à initiales, couleur stable par adresse (aucune image externe chargée) */
export function SenderAvatar({ address, className }: { address: Address | null | undefined; className?: string }) {
  const h = address ? hue(address.email) : 270;
  return (
    <span
      aria-hidden
      className={cn("grid size-9 shrink-0 place-items-center rounded-full text-xs font-semibold text-white select-none", className)}
      style={{ background: `oklch(0.6 0.13 ${h})` }}
    >
      {initials(address)}
    </span>
  );
}
