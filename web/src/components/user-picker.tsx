import { createContext, useContext, useMemo, useRef, useState } from "react";
import { UserPlus } from "lucide-react";
import { Avatar } from "./ui/avatar";
import { useT } from "@/lib/i18n";
import { site } from "@/lib/site";
import { isLocalId, type PickerUser } from "@/lib/types";
import { cn, DISCORD_ID } from "@/lib/utils";

export type { PickerUser };

// Liste des comptes connus, fournie une fois par la page (UsersProvider)
const UsersContext = createContext<PickerUser[]>([]);

/** Comptes connus (sélecteurs plus riches que `UserPicker`, comme les personnes d'une nouvelle boîte mail) */
export function useUsers() {
  return useContext(UsersContext);
}

export function UsersProvider({ users, children }: { users: PickerUser[]; children: React.ReactNode }) {
  return <UsersContext.Provider value={users}>{children}</UsersContext.Provider>;
}

/**
 * Choix d'un utilisateur par son nom (avatar, recherche) au lieu de taper un identifiant.
 * Un ID Discord brut reste accepté pour quelqu'un qui n'a pas encore de compte (`raw`, si la connexion Discord existe).
 * `onPick` reçoit l'identifiant du compte ; avec `name`, un champ caché le transmet aussi aux formulaires.
 * `discordIds` : le vrai ID Discord plutôt que l'identifiant du compte, quand il y en a un.
 */
export function UserPicker({
  onPick, exclude = [], placeholder, className, name, required, size = "sm", raw = site.discord, discordIds,
}: {
  onPick?: (discordId: string) => void;
  exclude?: string[];
  placeholder?: string;
  className?: string;
  name?: string;
  required?: boolean;
  size?: "sm" | "md";
  raw?: boolean;
  discordIds?: boolean;
}) {
  const t = useT();
  const users = useContext(UsersContext);
  const [q, setQ] = useState("");
  const [open, setOpen] = useState(false);
  const [picked, setPicked] = useState<PickerUser | null>(null);
  const [active, setActive] = useState(0);
  const input = useRef<HTMLInputElement>(null);

  const matches = useMemo(() => {
    const s = q.trim().toLowerCase();
    return users
      .filter((u) => !exclude.includes(u.discordId))
      .filter((u) => !s || [u.name, u.username ?? "", u.discordId, u.discord ?? ""].some((x) => x.toLowerCase().includes(s)))
      .slice(0, 8);
  }, [users, q, exclude]);
  const rawId = raw && DISCORD_ID.test(q.trim()) && !users.some((u) => u.discordId === q.trim() || u.discord === q.trim()) ? q.trim() : null;
  const options: (PickerUser | { raw: string })[] = [...matches, ...(rawId ? [{ raw: rawId }] : [])];

  const choose = (o: PickerUser | { raw: string }) => {
    const id = "raw" in o ? o.raw : discordIds && o.discord ? o.discord : o.discordId;
    setOpen(false);
    if (name) {
      setPicked("raw" in o ? { discordId: id, name: id, avatar: null, username: null } : { ...o, discordId: id });
      setQ("");
    } else {
      setQ("");
      onPick?.(id);
    }
  };

  const h = size === "sm" ? "h-7 text-xs" : "h-9 text-sm";
  return (
    <div className={cn("relative", className)}>
      {name && <input type="hidden" name={name} value={picked?.discordId ?? ""} required={required} />}
      {name && picked && !open ? (
        <button
          type="button"
          onClick={() => { setOpen(true); setTimeout(() => input.current?.focus()); }}
          className={cn("flex w-full cursor-pointer items-center gap-2 rounded-md border border-input bg-background/60 px-2", h)}
        >
          <Avatar src={picked.avatar} name={picked.name} className="size-5" />
          <span className="truncate">{picked.name}</span>
          {picked.name !== picked.discordId && (
            <span className="ml-auto truncate font-mono text-[10px] text-muted-foreground">{isLocalId(picked.discordId) ? `@${picked.username}` : picked.discordId}</span>
          )}
        </button>
      ) : (
        <div className="relative">
          <UserPlus className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <input
            ref={input}
            value={q}
            placeholder={placeholder ?? t.users.picker.placeholder}
            onChange={(e) => { setQ(e.target.value); setOpen(true); setActive(0); }}
            onFocus={() => setOpen(true)}
            onBlur={() => setTimeout(() => setOpen(false), 150)}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") { e.preventDefault(); setActive((a) => Math.min(a + 1, options.length - 1)); }
              if (e.key === "ArrowUp") { e.preventDefault(); setActive((a) => Math.max(a - 1, 0)); }
              if (e.key === "Enter") { e.preventDefault(); if (options[active]) choose(options[active]); }
              if (e.key === "Escape") setOpen(false);
            }}
            className={cn(
              "w-full min-w-0 rounded-md border border-input bg-background/60 pr-2 pl-7 outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/30",
              h, size === "sm" && "rounded-full",
            )}
          />
        </div>
      )}
      {open && (
        <div className="absolute z-50 mt-1 max-h-72 w-64 overflow-auto rounded-lg border bg-card p-1 shadow-xl">
          {options.map((o, i) => (
            <button
              key={"raw" in o ? o.raw : o.discordId}
              type="button"
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => choose(o)}
              onMouseEnter={() => setActive(i)}
              className={cn("flex w-full cursor-pointer items-center gap-2 rounded-md px-2 py-1.5 text-left text-sm", i === active && "bg-muted")}
            >
              {"raw" in o ? (
                <>
                  <span className="grid size-6 place-items-center rounded-full bg-accent text-accent-foreground"><UserPlus className="size-3.5" /></span>
                  <span className="min-w-0">
                    <span className="block text-xs">{t.users.picker.newUser}</span>
                    <span className="block font-mono text-[11px] text-muted-foreground">{o.raw}</span>
                  </span>
                </>
              ) : (
                <>
                  <Avatar src={o.avatar} name={o.name} className="size-6" />
                  <span className="min-w-0">
                    <span className="block truncate">{o.name}</span>
                    <span className="block truncate text-[11px] text-muted-foreground">{o.username ? `@${o.username}` : o.discordId}</span>
                  </span>
                </>
              )}
            </button>
          ))}
          {options.length === 0 && (
            <p className="px-2 py-2 text-xs text-muted-foreground">{t.users.picker.empty(raw)}</p>
          )}
        </div>
      )}
    </div>
  );
}
