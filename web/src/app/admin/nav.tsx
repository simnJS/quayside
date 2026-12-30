import { useEffect, useRef } from "react";
import { Activity, Boxes, History, LayoutGrid, ListChecks, Mail, Users } from "lucide-react";
import { tabClass } from "@/components/ui/tabs";
import { useT } from "@/lib/i18n";
import { Link, usePathname } from "@/lib/nav";
import { hasModule, type Module } from "@/lib/site";
import { cn } from "@/lib/utils";

type Tab = { tab: "services" | "users" | "mail" | "lists" | "stacks" | "monitoring" | "events"; icon: React.ComponentType; module?: Module };

const GROUPS: { group: "access" | "server"; tabs: Tab[] }[] = [
  {
    group: "access",
    tabs: [
      { tab: "services", icon: LayoutGrid },
      { tab: "users", icon: Users },
      { tab: "mail", icon: Mail, module: "mailAdmin" },
      { tab: "lists", icon: ListChecks },
      { tab: "events", icon: History },
    ],
  },
  { group: "server", tabs: [{ tab: "stacks", icon: Boxes, module: "agent" }, { tab: "monitoring", icon: Activity, module: "agent" }] },
];

/** Pages of the administration: a column beside the page on wide screens, a row that scrolls above it on the others.
 *  `idLists`: the host agent has ID lists to edit (known page by page, not a module) */
export function AdminNav({ idLists }: { idLists: boolean }) {
  const t = useT().admin;
  const path = usePathname();
  const row = useRef<HTMLElement>(null);
  // The open page stays in sight in the row
  useEffect(() => {
    const link = row.current?.querySelector<HTMLElement>("[aria-current=page]");
    if (row.current && link) row.current.scrollLeft = link.offsetLeft - (row.current.clientWidth - link.offsetWidth) / 2;
  }, [path]);
  const groups = GROUPS.map((g) => ({
    ...g,
    tabs: g.tabs.filter((x) => (x.tab === "lists" ? idLists : !x.module || hasModule(x.module))).map((x) => ({ ...x, href: `/admin/${x.tab}`, on: path.startsWith(`/admin/${x.tab}`) })),
  })).filter((g) => g.tabs.length > 0);
  return (
    <>
      <nav ref={row} aria-label={t.title} className="relative -mx-4 -mt-6 mb-6 flex overflow-x-auto border-b px-1 [scrollbar-width:none] sm:-mx-6 sm:-mt-8 sm:px-3 lg:hidden">
        {groups.flatMap((g) => g.tabs).map(({ tab, href, on }) => (
          <Link key={tab} href={href} aria-current={on ? "page" : undefined} className={tabClass(on)}>{t.tabs[tab]}</Link>
        ))}
      </nav>
      <nav aria-label={t.title} className="sticky top-22 hidden h-fit gap-6 lg:grid">
        {groups.map(({ group, tabs }) => (
          <div key={group} className="grid gap-0.5">
            <p className="px-2.5 pb-1.5 text-xs font-medium text-muted-foreground">{t.groups[group]}</p>
            {tabs.map(({ tab, icon: Icon, href, on }) => (
              <Link
                key={tab} href={href} aria-current={on ? "page" : undefined}
                className={cn(
                  "flex h-8 items-center gap-2.5 rounded-md px-2.5 transition-colors pointer-coarse:h-10 [&_svg]:size-4 [&_svg]:shrink-0",
                  on ? "bg-muted font-medium" : "text-muted-foreground hover:bg-muted/60 hover:text-foreground",
                )}
              >
                <Icon /> {t.tabs[tab]}
              </Link>
            ))}
          </div>
        ))}
      </nav>
    </>
  );
}
