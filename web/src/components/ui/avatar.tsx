import { cn, hue } from "@/lib/utils";

/** Two letters at most: first and last word, or the first two of a single one */
export function initials(name: string) {
  const words = name.trim().split(/[\s._-]+/).filter(Boolean);
  const letters = words.length > 1 ? [words[0], words[words.length - 1]].map((w) => [...w][0]) : [...(words[0] ?? "?")].slice(0, 2);
  return letters.join("").toUpperCase();
}

const tint = (key: string) => ({ "--h": hue(key) }) as React.CSSProperties;
export const TINT = "bg-[oklch(0.93_0.045_var(--h))] text-[oklch(0.4_0.11_var(--h))] dark:bg-[oklch(0.34_0.06_var(--h))] dark:text-[oklch(0.88_0.07_var(--h))]";

/** Picture of an account (Discord's, copied by the identity server), or its initials on a colour of its own */
export function Avatar({ src, name, id, className }: { src?: string | null; name: string; /** What the colour comes from; the name by default */ id?: string; className?: string }) {
  return (
    <span
      aria-hidden style={src ? undefined : tint(id ?? name)}
      className={cn("inline-flex size-8 shrink-0 items-center justify-center overflow-hidden rounded-full text-xs font-medium select-none", !src && TINT, className)}
    >
      {src ? <img src={src} alt="" className="size-full object-cover" referrerPolicy="no-referrer" /> : initials(name)}
    </span>
  );
}

/** A service: its initial on a colour of its own, the same everywhere */
export function ServiceIcon({ slug, name, className }: { slug: string; name: string; className?: string }) {
  return (
    <span aria-hidden style={tint(slug)} className={cn("grid size-10 shrink-0 place-items-center rounded-lg text-base font-semibold select-none", TINT, className)}>
      {([...name.trim()][0] ?? "?").toUpperCase()}
    </span>
  );
}
