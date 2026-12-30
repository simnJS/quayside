import { useEffect, useRef } from "react";
import { Link } from "@/lib/nav";
import { usePathname } from "@/lib/nav";
import { Activity, Boxes, History, LayoutGrid, ListChecks, Mail, Users } from "lucide-react";
import { useT } from "@/lib/i18n";
import { hasModule, type Module } from "@/lib/site";
import { cn } from "@/lib/utils";

const TABS = [
  { tab: "services", icon: LayoutGrid },
  { tab: "users", icon: Users },
  { tab: "mail", icon: Mail, module: "mailAdmin" },
  { tab: "lists", icon: ListChecks },
  { tab: "stacks", icon: Boxes, module: "agent" },
  { tab: "monitoring", icon: Activity, module: "agent" },
  { tab: "events", icon: History },
] as const satisfies { tab: string; icon: unknown; module?: Module }[];

/** `idLists`: the host agent has ID lists to edit (known page by page, not a module) */
export function AdminNav({ idLists }: { idLists: boolean }) {
  const t = useT();
  const path = usePathname();
  const nav = useRef<HTMLElement>(null);
  // Sur mobile la barre défile : l'onglet actif reste visible
  useEffect(() => {
    nav.current?.querySelector<HTMLElement>("[aria-current=page]")?.scrollIntoView({ block: "nearest", inline: "center" });
  }, [path]);
  return (
    <nav ref={nav} className="-mx-4 flex gap-1 overflow-x-auto border-b px-4 [scrollbar-width:none]">
      {TABS.filter((x) => (x.tab === "lists" ? idLists : !("module" in x) || hasModule(x.module))).map(({ tab, icon: Icon }) => {
        const href = `/admin/${tab}`;
        const active = path.startsWith(href);
        return (
          <Link
            key={href}
            href={href}
            aria-current={active ? "page" : undefined}
            className={cn(
              "relative flex items-center gap-2 px-3 py-2.5 text-sm whitespace-nowrap transition-colors [&_svg]:size-4",
              active ? "text-foreground" : "text-muted-foreground hover:text-foreground",
            )}
          >
            <Icon /> {t.admin.tabs[tab]}
            {active && <span className="absolute inset-x-2 -bottom-px h-0.5 rounded-full bg-primary" />}
          </Link>
        );
      })}
    </nav>
  );
}
