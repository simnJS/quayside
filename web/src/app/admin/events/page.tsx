import { LogIn, LogOut, ShieldAlert, AppWindow } from "lucide-react";
import { usePage } from "@/lib/nav";
import type { IdEvent } from "@/lib/types";
import { Avatar } from "@/components/ui/avatar";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { dateTime, timeAgo, useT, type Messages } from "@/lib/i18n";

type Action = keyof Messages["events"]["actions"];
type Meta = { icon: React.ComponentType<{ className?: string }>; variant: "success" | "danger" | "outline" | "default" };

const ACTIONS: Record<Action, Meta> = {
  login: { icon: LogIn, variant: "success" },
  login_failed: { icon: ShieldAlert, variant: "danger" },
  logout: { icon: LogOut, variant: "outline" },
  authorize: { icon: AppWindow, variant: "default" },
};

type Event = IdEvent & { user: { name: string; avatar: string | null } | null };

export default function EventsPage() {
  const t = useT();
  const { events } = usePage<{ events: Event[] }>().data;
  return (
    <Card className="overflow-hidden">
      <ul className="divide-y">
        {events.map((e) => {
          const meta: Meta = ACTIONS[e.action as Action] ?? { icon: LogIn, variant: "outline" };
          const label = t.events.actions[e.action as Action] ?? e.action;
          const u = e.user;
          const name = u?.name ?? e.username ?? e.discordId ?? t.events.unknown;
          return (
            <li key={e.id} className="flex items-center gap-3 px-4 py-2.5 text-sm">
              <Avatar src={u?.avatar} name={name} className="size-7 shrink-0" />
              <div className="min-w-0 flex-1">
                <div className="truncate" title={e.app ? `${name} → ${e.app}` : name}>
                  <span className="font-medium">{name}</span>
                  {e.app && <span className="text-muted-foreground"> → {e.app}</span>}
                </div>
                <div className="truncate text-xs text-muted-foreground">
                  {e.ip ?? ""}{e.place ? ` · ${e.place}` : ""}
                </div>
              </div>
              <div className="flex shrink-0 flex-col items-end gap-1 sm:flex-row sm:items-center sm:gap-3">
                <Badge variant={meta.variant}><meta.icon className="size-3" /> {label}</Badge>
                <time className="text-right text-xs whitespace-nowrap text-muted-foreground sm:w-28" dateTime={e.at} title={dateTime(e.at)}>
                  {timeAgo(e.at)}
                </time>
              </div>
            </li>
          );
        })}
        {events.length === 0 && <li className="p-8 text-center text-sm text-muted-foreground">{t.events.empty}</li>}
      </ul>
    </Card>
  );
}
