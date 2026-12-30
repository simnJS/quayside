import { createContext, useContext, useId, useMemo, useState } from "react";
import * as P from "@radix-ui/react-popover";
import { ChevronDown, UserPlus } from "lucide-react";
import { useT } from "@/lib/i18n";
import { site } from "@/lib/site";
import { isLocalId, type PickerUser } from "@/lib/types";
import { cn, DISCORD_ID } from "@/lib/utils";
import { Avatar } from "./ui/avatar";
import { AddButton } from "./ui/button";
import { fieldClass, SearchInput } from "./ui/input";
import { popup } from "./ui/menu";

export type { PickerUser };

// Known accounts, given once by the page (UsersProvider)
const UsersContext = createContext<PickerUser[]>([]);

/** Known accounts (for richer pickers than `UserPicker`, such as the people of a new mailbox) */
export function useUsers() {
  return useContext(UsersContext);
}

export function UsersProvider({ users, children }: { users: PickerUser[]; children: React.ReactNode }) {
  return <UsersContext.Provider value={users}>{children}</UsersContext.Provider>;
}

type Choice = PickerUser | { raw: string };

/**
 * Choice of an account by its name (picture, search) rather than by typing an identifier. A raw Discord ID is accepted
 * for someone without an account yet (`raw`, when the Discord sign-in exists).
 * Without `value`, a small "Add" button whose list acts at once; with it, a field that keeps the choice.
 * `discordIds`: the real Discord ID rather than the identifier of the account, when there is one.
 */
export function UserPicker({ onPick, value, exclude = [], label, id, raw = site.discord, discordIds, disabled }: {
  onPick: (id: string) => void;
  value?: string;
  exclude?: string[];
  label?: string;
  id?: string;
  raw?: boolean;
  discordIds?: boolean;
  disabled?: boolean;
}) {
  const t = useT().users.picker;
  const users = useUsers();
  const listId = useId();
  const [q, setQ] = useState("");
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);

  const idOf = (u: PickerUser) => (discordIds && u.discord ? u.discord : u.discordId);
  const matches = useMemo(() => {
    const s = q.trim().toLowerCase();
    return users
      .filter((u) => !exclude.includes(u.discordId) && !exclude.includes(u.discord ?? ""))
      .filter((u) => !s || [u.name, u.username ?? "", u.discordId, u.discord ?? ""].some((x) => x.toLowerCase().includes(s)));
  }, [users, q, exclude]);
  const typed = q.trim();
  const options: Choice[] = [...matches, ...(raw && DISCORD_ID.test(typed) && !users.some((u) => u.discordId === typed || u.discord === typed) ? [{ raw: typed }] : [])];

  const choose = (o: Choice) => {
    onPick("raw" in o ? o.raw : idOf(o));
    setOpen(false);
  };
  const picked = value ? users.find((u) => idOf(u) === value) ?? { discordId: value, name: value, avatar: null, username: null } : null;

  return (
    <P.Root open={open} onOpenChange={(o) => { setOpen(o); setQ(""); setActive(0); }}>
      <P.Trigger asChild>
        {value === undefined ? (
          <AddButton disabled={disabled}>{label ?? t.add}</AddButton>
        ) : (
          <button type="button" id={id} disabled={disabled} className={cn(fieldClass, "flex items-center gap-2 text-left", picked && "pl-2")}>
            {picked ? (
              <>
                <Avatar src={picked.avatar} name={picked.name} id={picked.discordId} className="size-6 text-[10px]" />
                <span className="truncate">{picked.name}</span>
              </>
            ) : <span className="truncate text-muted-foreground">{label ?? t.choose}</span>}
            <ChevronDown className="ml-auto size-4 shrink-0 text-muted-foreground" />
          </button>
        )}
      </P.Trigger>
      <P.Portal>
        <P.Content align="start" sideOffset={6} collisionPadding={8} className={cn(popup, "flex max-h-(--radix-popover-content-available-height) w-72 flex-col overflow-hidden p-0")}
          onKeyDown={(e) => {
            const to = { ArrowDown: active + 1, ArrowUp: active - 1 }[e.key];
            if (to !== undefined && options.length) { e.preventDefault(); setActive((to + options.length) % options.length); }
            if (e.key === "Enter") { e.preventDefault(); if (options[active]) choose(options[active]); }
          }}>
          <div className="border-b p-1.5" role="combobox" aria-expanded aria-controls={listId} aria-haspopup="listbox">
            <SearchInput value={q} onChange={(v) => { setQ(v); setActive(0); }} placeholder={raw ? t.searchDiscord : t.search} />
          </div>
          <div role="listbox" id={listId} className="max-h-64 overflow-y-auto p-1">
            {options.map((o, i) => (
              <button
                key={"raw" in o ? o.raw : o.discordId} type="button" role="option" aria-selected={i === active} tabIndex={-1}
                ref={(el) => { if (i === active) el?.scrollIntoView({ block: "nearest" }); }}
                onClick={() => choose(o)} onPointerMove={() => setActive(i)}
                className={cn("flex min-h-10 w-full items-center gap-2.5 rounded-sm px-2 py-1 text-left", i === active && "bg-muted")}
              >
                {"raw" in o ? (
                  <>
                    <span className="grid size-7 shrink-0 place-items-center rounded-full bg-accent text-accent-foreground"><UserPlus className="size-4" /></span>
                    <span className="min-w-0"><span className="block">{t.newUser}</span><span className="block truncate font-mono text-xs text-muted-foreground">{o.raw}</span></span>
                  </>
                ) : (
                  <>
                    <Avatar src={o.avatar} name={o.name} id={o.discordId} className="size-7" />
                    <span className="min-w-0">
                      <span className="block truncate">{o.name}</span>
                      <span className="block truncate text-xs text-muted-foreground">{o.username ? `@${o.username}` : isLocalId(o.discordId) ? "" : o.discordId}</span>
                    </span>
                  </>
                )}
              </button>
            ))}
            {options.length === 0 && <p className="px-2 py-3 text-muted-foreground">{t.empty(raw)}</p>}
          </div>
        </P.Content>
      </P.Portal>
    </P.Root>
  );
}
