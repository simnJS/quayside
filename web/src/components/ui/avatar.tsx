import { cn } from "@/lib/utils";

/** Avatar du compte (celui de Discord, synchronisé par le serveur d'identité) ; initiales en repli. */
export function Avatar({ src, name, className }: { src?: string | null; name: string; className?: string }) {
  return (
    <span className={cn("relative inline-flex size-9 shrink-0 overflow-hidden rounded-full bg-muted ring-1 ring-border", className)}>
      {src ? (
        // eslint-disable-next-line @next/next/no-img-element
        <img src={src} alt={name} className="size-full object-cover" referrerPolicy="no-referrer" />
      ) : (
        <span className="m-auto text-xs font-semibold uppercase">{name.slice(0, 2)}</span>
      )}
    </span>
  );
}
