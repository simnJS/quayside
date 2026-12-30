import { useMemo, useState } from "react";
import { ExternalLink, Globe, KeyRound, Loader2, Lock, LockOpen, Search, ShieldCheck, Unlock, X } from "lucide-react";
import { discordLockAction, grantAction, revokeAction } from "../actions";
import { useAction } from "@/components/use-action";
import { Avatar } from "@/components/ui/avatar";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { StatusDot } from "@/components/status-dot";
import { UserPicker } from "@/components/user-picker";
import { useT } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import { AppMode } from "./app-mode";

export type RouterState = "discord" | "oidc" | "exception" | "basic" | "public";
type Member = { discordId: string; name: string; avatar: string | null };
export type ServiceView = {
  name: string;
  /** false: no host agent, the card is an app of the identity server (accesses only) */
  stack: boolean;
  up: boolean;
  containers: number;
  locked: boolean;
  note: string | null;
  ports: string[];
  routers: { name: string; hosts: string[]; paths: string[]; state: RouterState; toggleable: boolean }[];
  apps: { slug: string; name: string; kind: "oidc" | "forward" | "other"; url: string; members: Member[]; mode: "private" | "closed"; closedMessage: string | null }[];
};

const STATE: Record<RouterState, { variant: "admin" | "default" | "outline" | "warning" | "success"; icon: React.ComponentType<{ className?: string }> }> = {
  discord: { variant: "admin", icon: Lock },
  oidc: { variant: "success", icon: ShieldCheck },
  exception: { variant: "outline", icon: LockOpen },
  basic: { variant: "warning", icon: KeyRound },
  public: { variant: "outline", icon: Globe },
};

/** Behind a sign-in: a router of the stack, or, without a host agent, the app itself */
const isProtected = (s: ServiceView) =>
  s.stack ? s.routers.some((r) => r.state === "discord" || r.state === "oidc") : s.apps.some((a) => a.kind !== "other");

const FILTERS = ["all", "discord", "public"] as const;

export function ServicesPanel({ services, adminCount }: { services: ServiceView[]; adminCount: number }) {
  const t = useT();
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState<(typeof FILTERS)[number]>("all");
  const protectedCount = services.filter(isProtected).length;
  const shown = useMemo(() => {
    const s = q.toLowerCase();
    return services.filter((svc) => {
      if (s && ![svc.name, ...svc.routers.flatMap((r) => r.hosts), ...svc.apps.map((a) => a.name)].some((x) => x.toLowerCase().includes(s))) return false;
      const discord = isProtected(svc);
      if (filter === "discord") return discord;
      if (filter === "public") return !discord;
      return true;
    });
  }, [services, q, filter]);

  return (
    <>
      <div className="mb-5 grid grid-cols-3 gap-2 sm:gap-3">
        <Stat label={t.services.services} value={services.length} />
        <Stat label={t.services.protected} value={protectedCount} accent />
        <Stat label={t.services.admins} value={adminCount} />
      </div>
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <div className="flex rounded-lg border bg-card p-0.5">
          {FILTERS.map((f) => (
            <button key={f} type="button" onClick={() => setFilter(f)}
              className={cn("cursor-pointer rounded-md px-3 py-1 text-sm transition", filter === f ? "bg-muted font-medium" : "text-muted-foreground hover:text-foreground")}>
              {t.services.filters[f]}
            </button>
          ))}
        </div>
        <div className="relative ml-auto w-full sm:w-64">
          <Search className="pointer-events-none absolute top-2.5 left-2.5 size-4 text-muted-foreground" />
          <Input placeholder={t.services.search} value={q} onChange={(e) => setQ(e.target.value)} className="pl-8" />
        </div>
      </div>
      <div className="grid gap-4">
        {shown.map((s) => <ServiceCard key={s.name} service={s} />)}
      </div>
    </>
  );
}

function Stat({ label, value, accent }: { label: string; value: number; accent?: boolean }) {
  return (
    <Card className={cn("min-w-0 p-3 sm:p-4", accent && "border-primary/40 bg-primary/5")}>
      <div className="text-xl font-semibold tabular-nums sm:text-2xl">{value}</div>
      <div className="text-xs leading-snug text-muted-foreground">{label}</div>
    </Card>
  );
}

function ServiceCard({ service: s }: { service: ServiceView }) {
  const t = useT();
  return (
    <Card className="overflow-hidden">
      <div className="flex flex-wrap items-center gap-3 border-b bg-muted/30 px-4 py-3">
        {s.stack && <StatusDot up={s.up} pending={s.containers === 0} />}
        <h3 className="font-semibold">{s.name}</h3>
        {s.locked && <Badge variant="outline"><Lock className="size-3" /> {t.services.critical}</Badge>}
        {s.ports.map((p) => <Badge key={p} variant="outline" className="font-mono">{p}</Badge>)}
        {s.note && <p className="w-full text-xs text-muted-foreground sm:order-last">{s.note}</p>}
      </div>
      <div className={cn("grid [&>*]:min-w-0", s.stack && "lg:grid-cols-2 lg:divide-x")}>
        {s.stack && (
          <div className="divide-y">
            {s.routers.length === 0 && <p className="p-4 text-sm text-muted-foreground">{t.services.noHttp}</p>}
            {s.routers.map((r) => <RouterRow key={r.name} stack={s.name} router={r} />)}
          </div>
        )}
        <div className={cn("p-4", s.stack && "border-t lg:border-t-0")}>
          <AccessBlock service={s} />
        </div>
      </div>
    </Card>
  );
}

function RouterRow({ stack, router: r }: { stack: string; router: ServiceView["routers"][number] }) {
  const t = useT();
  const l = t.services.lock;
  const { pending, run } = useAction();
  const [opening, setOpening] = useState(false);
  const [paths, setPaths] = useState("");
  const meta = STATE[r.state];
  const on = r.state === "discord";
  return (
    <div className="p-4">
      <div className="flex items-center gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-2 font-mono text-sm">
            {r.hosts.map((h) => (
              <a key={h} href={`https://${h}${r.paths[0] ?? ""}`} target="_blank" rel="noreferrer" className="hover:underline">{h}</a>
            ))}
            {r.paths.length > 0 && <span className="text-muted-foreground">{r.paths.join(" ")}</span>}
          </div>
          <div className="mt-1 flex items-center gap-2">
            <Badge variant={meta.variant}><meta.icon className="size-3" /> {t.services.states[r.state]}</Badge>
            <span className="font-mono text-[11px] text-muted-foreground">{r.name}</span>
          </div>
        </div>
        {pending ? (
          <Loader2 className="size-5 animate-spin text-muted-foreground" />
        ) : r.toggleable ? (
          <Switch
            checked={on}
            label={on ? l.remove : l.enable}
            onChange={() => {
              if (on) {
                if (confirm(l.confirmRemove(`${r.hosts.join(", ")}${r.paths.join(" ")}`)))
                  run(() => discordLockAction(stack, r.name, false));
              } else setOpening((v) => !v);
            }}
          />
        ) : null}
      </div>
      {opening && !on && (
        <form
          className="mt-3 grid gap-2 rounded-lg border border-primary/30 bg-primary/5 p-3"
          onSubmit={(e) => {
            e.preventDefault();
            const list = paths.split(/[\s,]+/).filter(Boolean);
            run(() => discordLockAction(stack, r.name, true, list), (res) => res.ok && setOpening(false));
          }}
        >
          <p className="flex items-center gap-2 text-sm font-medium"><Lock className="size-4 text-primary" /> {l.title}</p>
          <p className="text-xs text-muted-foreground">{l.hint}</p>
          <Input value={paths} onChange={(e) => setPaths(e.target.value)} placeholder={l.paths} className="font-mono text-xs" />
          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" size="sm" onClick={() => setOpening(false)}>{l.cancel}</Button>
            <Button size="sm"><Lock /> {l.submit}</Button>
          </div>
        </form>
      )}
    </div>
  );
}

function Switch({ checked, onChange, label }: { checked: boolean; onChange: () => void; label: string }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      title={label}
      onClick={onChange}
      className={cn(
        "relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border transition-colors",
        checked ? "border-primary bg-primary" : "bg-muted",
      )}
    >
      <span className={cn("grid size-5 place-items-center rounded-full bg-white shadow transition-transform", checked ? "translate-x-5" : "translate-x-0.5")}>
        {checked ? <Lock className="size-3 text-primary" /> : <Unlock className="size-3 text-muted-foreground" />}
      </span>
    </button>
  );
}

function AccessBlock({ service }: { service: ServiceView }) {
  const t = useT();
  const apps = service.apps;
  if (apps.length === 0)
    return (
      <p className="text-sm text-muted-foreground">
        {service.locked || service.routers.length === 0
          ? t.services.access.unmanaged
          : t.services.access.noApp}
      </p>
    );
  return (
    <div className="grid gap-4">
      {apps.map((a) => <AppAccess key={a.slug} app={a} />)}
      <p className="text-xs text-muted-foreground">{t.services.access.adminsAll}</p>
    </div>
  );
}

function AppAccess({ app }: { app: ServiceView["apps"][number] }) {
  const t = useT();
  const a = t.services.access;
  const { pending, run } = useAction();
  return (
    <div>
      <div className="mb-2 flex items-center gap-2 text-sm">
        <span className="font-medium">{app.name}</span>
        <Badge variant="outline">{app.kind === "oidc" ? "OIDC" : app.kind === "forward" ? "forward-auth" : "app"}</Badge>
        <a href={app.url} target="_blank" rel="noreferrer" className="text-muted-foreground hover:text-foreground"><ExternalLink className="size-3.5" /></a>
        {pending && <Loader2 className="size-4 animate-spin text-muted-foreground" />}
      </div>
      <AppMode app={app} />
      <div className="flex flex-wrap items-center gap-1.5">
        {app.members.map((m) => (
          <span key={m.discordId} className="flex items-center gap-1.5 rounded-full border bg-background/50 py-0.5 pr-1 pl-0.5 text-xs" title={m.discordId}>
            <Avatar src={m.avatar} name={m.name} className="size-5" />
            {m.name}
            <button
              type="button" disabled={pending} aria-label={a.remove(m.name)}
              className="cursor-pointer rounded-full p-0.5 text-muted-foreground hover:text-destructive"
              onClick={() => confirm(a.confirmRevoke(app.name, m.name)) && run(() => revokeAction(m.discordId, app.slug))}
            >
              <X className="size-3" />
            </button>
          </span>
        ))}
        {app.members.length === 0 && <span className="text-xs text-muted-foreground">{a.adminsOnly}</span>}
        <UserPicker
          className="w-44"
          exclude={app.members.map((m) => m.discordId)}
          onPick={(discordId) => {
            const fd = new FormData();
            fd.set("discordId", discordId);
            fd.set("app", app.slug);
            run(() => grantAction(null, fd));
          }}
        />
      </div>
    </div>
  );
}
