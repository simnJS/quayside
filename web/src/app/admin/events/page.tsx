import { useState } from "react";
import { AppWindow, History, LogIn, LogOut, ShieldAlert } from "lucide-react";
import { PageHeader } from "@/components/page-header";
import { Avatar } from "@/components/ui/avatar";
import { Badge, type BadgeVariant } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/states";
import { Table, Td, Th, Tr } from "@/components/ui/table";
import { Segmented } from "@/components/ui/tabs";
import { dateTime, timeAgo, useT, type Messages } from "@/lib/i18n";
import { usePage } from "@/lib/nav";
import type { IdEvent } from "@/lib/types";

type Action = keyof Messages["events"]["actions"];
type Meta = { icon: React.ComponentType; variant: BadgeVariant };

const ACTIONS: Record<Action, Meta> = {
  login: { icon: LogIn, variant: "success" },
  login_failed: { icon: ShieldAlert, variant: "danger" },
  logout: { icon: LogOut, variant: "outline" },
  authorize: { icon: AppWindow, variant: "outline" },
};

type Event = IdEvent & { user: { name: string; avatar: string | null } | null };
const FILTERS = ["all", "login", "login_failed", "authorize"] as const;

export default function EventsPage() {
  const t = useT().events;
  const { events } = usePage<{ events: Event[] }>().data;
  const [filter, setFilter] = useState<(typeof FILTERS)[number]>("all");
  const shown = filter === "all" ? events : events.filter((e) => e.action === filter);
  return (
    <>
      <PageHeader title={t.title} description={t.description} />
      {events.length > 0 && <Segmented label={t.filter} value={filter} onChange={setFilter} className="mb-4 max-sm:w-full" items={FILTERS.map((f) => ({ value: f, label: t.filters[f] }))} />}
      <Card className="overflow-hidden">
        {shown.length === 0 ? <EmptyState icon={History} title={t.empty} /> : (
          <Table>
            <thead>
              <tr>
                <Th>{t.columns.user}</Th>
                <Th className="max-md:hidden">{t.columns.event}</Th>
                <Th className="max-md:hidden">{t.columns.from}</Th>
                <Th className="text-right">{t.columns.when}</Th>
              </tr>
            </thead>
            <tbody>
              {shown.map((e) => {
                const meta: Meta = ACTIONS[e.action] ?? { icon: LogIn, variant: "outline" };
                const name = e.user?.name ?? e.username ?? e.discordId ?? t.unknown;
                const what = (
                  <span className="flex min-w-0 items-center gap-2">
                    <Badge variant={meta.variant}><meta.icon /> {t.actions[e.action] ?? e.action}</Badge>
                    {e.app && <span className="truncate">{e.app}</span>}
                  </span>
                );
                const from = [e.place, e.ip].filter(Boolean).join(" · ");
                return (
                  <Tr key={e.id}>
                    <Td className="max-w-0 md:max-w-60">
                      <div className="flex min-w-0 items-center gap-2.5">
                        <Avatar src={e.user?.avatar} name={name} id={e.discordId ?? undefined} className="size-7 max-md:self-start" />
                        <div className="grid min-w-0 gap-1">
                          <span className="truncate font-medium" title={name}>{name}</span>
                          <span className="md:hidden">{what}</span>
                          <span className="truncate text-xs text-muted-foreground md:hidden">{from}</span>
                        </div>
                      </div>
                    </Td>
                    <Td className="max-md:hidden">{what}</Td>
                    <Td className="text-muted-foreground max-md:hidden">{from}</Td>
                    <Td className="w-28 text-right whitespace-nowrap text-muted-foreground max-md:align-top"><time dateTime={e.at} title={dateTime(e.at)}>{timeAgo(e.at)}</time></Td>
                  </Tr>
                );
              })}
            </tbody>
          </Table>
        )}
      </Card>
    </>
  );
}
