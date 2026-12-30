import { useMemo, useState } from "react";
import { ExternalLink, Globe, KeyRound, LayoutGrid, Lock, LockOpen, ShieldCheck } from "lucide-react";
import { discordLockAction, grantAction, revokeAction } from "../actions";
import { ask } from "@/components/ask";
import { PageHeader } from "@/components/page-header";
import { StatusDot } from "@/components/status-dot";
import { useAction } from "@/components/use-action";
import { UserPicker } from "@/components/user-picker";
import { Badge, type BadgeVariant } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { PersonChip } from "@/components/ui/chip";
import { Dialog } from "@/components/ui/dialog";
import { Field, Input, SearchInput, Switch } from "@/components/ui/input";
import { EmptyState } from "@/components/ui/states";
import { Segmented } from "@/components/ui/tabs";
import { Tooltip } from "@/components/ui/tooltip";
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

const STATE: Record<RouterState, { variant: BadgeVariant; icon: React.ComponentType }> = {
  discord: { variant: "accent", icon: Lock },
  oidc: { variant: "accent", icon: ShieldCheck },
  exception: { variant: "outline", icon: LockOpen },
  basic: { variant: "outline", icon: KeyRound },
  public: { variant: "outline", icon: Globe },
};

/** Behind a sign-in: a router of the stack, or, without a host agent, the app itself */
const isProtected = (s: ServiceView) =>
  s.stack ? s.routers.some((r) => r.state === "discord" || r.state === "oidc") : s.apps.some((a) => a.kind !== "other");

type Filter = "all" | "discord" | "public";

export function ServicesPanel({ services, adminCount }: { services: ServiceView[]; adminCount: number }) {
  const t = useT().services;
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const count = { all: services.length, discord: services.filter(isProtected).length, public: services.filter((s) => !isProtected(s)).length };
  const shown = useMemo(() => {
    const s = q.trim().toLowerCase();
    return services.filter((svc) => {
      if (s && ![svc.name, ...svc.routers.flatMap((r) => r.hosts), ...svc.apps.map((a) => a.name)].some((x) => x.toLowerCase().includes(s))) return false;
      return filter === "all" || isProtected(svc) === (filter === "discord");
    });
  }, [services, q, filter]);

  return (
    <>
      <PageHeader title={t.services} description={t.description(adminCount)} />
      {services.length === 0 ? (
        <Card><EmptyState icon={LayoutGrid} title={t.empty} hint={t.emptyHint} /></Card>
      ) : (
        <>
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <Segmented label={t.filter} value={filter} onChange={setFilter} className="max-sm:w-full"
              items={(["all", "discord", "public"] as const).map((f) => ({ value: f, label: t.filters[f], count: count[f] }))} />
            <SearchInput value={q} onChange={setQ} placeholder={t.search} className="w-full sm:w-64" />
          </div>
          <div className="grid gap-3 sm:gap-4">
            {shown.map((s) => <ServiceCard key={s.name} service={s} />)}
            {shown.length === 0 && <Card><EmptyState title={t.noMatch} /></Card>}
          </div>
        </>
      )}
    </>
  );
}

function ServiceCard({ service: s }: { service: ServiceView }) {
  const t = useT().services;
  // An empty second column says nothing: the addresses take the whole width
  const access = s.apps.length > 0 || s.routers.some((r) => r.toggleable);
  return (
    <Card>
      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5 border-b px-4 py-3 sm:px-5">
        {s.stack && <Tooltip text={s.containers === 0 ? t.noContainers : s.up ? t.up : t.down}><span className="grid size-4 place-items-center"><StatusDot up={s.up} pending={s.containers === 0} /></span></Tooltip>}
        <h2 className="min-w-0 truncate font-semibold">{s.name}</h2>
        {s.locked && <Badge variant="outline" title={t.criticalHint}><Lock /> {t.critical}</Badge>}
        {s.ports.map((p) => <Badge key={p} variant="outline">{t.port(p)}</Badge>)}
        {s.note && <p className="w-full text-muted-foreground">{s.note}</p>}
      </div>
      <div className={cn("grid", s.stack && access && "lg:grid-cols-2 lg:divide-x")}>
        {s.stack && (
          <div className="min-w-0 divide-y">
            {s.routers.length === 0 && <p className="px-4 py-3.5 text-muted-foreground sm:px-5">{t.noHttp}</p>}
            {s.routers.map((r) => <RouterRow key={r.name} stack={s.name} router={r} />)}
          </div>
        )}
        {access && (
          <div className={cn("min-w-0 divide-y", s.stack && "max-lg:border-t")}>
            {s.apps.map((a) => <AppAccess key={a.slug} app={a} />)}
            {s.apps.length === 0 && <p className="px-4 py-3.5 text-muted-foreground sm:px-5">{t.access.noApp}</p>}
          </div>
        )}
      </div>
    </Card>
  );
}

function RouterRow({ stack, router: r }: { stack: string; router: ServiceView["routers"][number] }) {
  const t = useT().services;
  const l = t.lock;
  const { pending, run } = useAction();
  const [opening, setOpening] = useState(false);
  const [paths, setPaths] = useState("");
  const meta = STATE[r.state];
  const on = r.state === "discord";
  const target = `${r.hosts.join(", ")}${r.paths.join(" ")}`;
  return (
    <div className="flex min-h-12 items-start gap-3 px-4 py-3.5 sm:px-5">
      <div className="min-w-0 flex-1" title={r.name}>
        <div className="flex flex-wrap items-center gap-x-2 break-all">
          {r.hosts.map((h) => <a key={h} href={`https://${h}${r.paths[0] ?? ""}`} target="_blank" rel="noreferrer" className="hit underline-offset-3 hover:underline">{h}</a>)}
          {r.paths.length > 0 && <span className="text-muted-foreground">{r.paths.join(" ")}</span>}
        </div>
      </div>
      <Badge variant={meta.variant}><meta.icon /> {t.states[r.state]}</Badge>
      {r.toggleable && (
        <span className="flex h-5 items-center">
          <Switch
            checked={on} label={l.label(target)} disabled={pending}
            onChange={async () => {
              if (!on) return setOpening(true);
              if (await ask.confirm({ title: l.removeTitle(target), text: l.removeText, action: l.remove, danger: true })) run(() => discordLockAction(stack, r.name, false));
            }}
          />
        </span>
      )}
      <Dialog
        open={opening} onClose={() => setOpening(false)} title={l.title(target)} description={l.hint}
        footer={
          <>
            <Button variant="outline" onClick={() => setOpening(false)}>{l.cancel}</Button>
            <Button form={`lock-${r.name}`} loading={pending}>{l.submit}</Button>
          </>
        }
      >
        <form
          id={`lock-${r.name}`}
          onSubmit={(e) => {
            e.preventDefault();
            run(() => discordLockAction(stack, r.name, true, paths.split(/[\s,]+/).filter(Boolean)), (res) => res.ok && setOpening(false));
          }}
        >
          <Field label={l.paths} optional hint={l.pathsHint}>
            {(id, help) => <Input id={id} aria-describedby={help} value={paths} onChange={(e) => setPaths(e.target.value)} placeholder="/api/webhook, /health" />}
          </Field>
        </form>
      </Dialog>
    </div>
  );
}

const KIND = { oidc: "OIDC", forward: "forward-auth", other: null } as const;

function AppAccess({ app }: { app: ServiceView["apps"][number] }) {
  const a = useT().services.access;
  const { pending, run } = useAction();
  return (
    <div className="grid gap-3 px-4 py-3.5 sm:px-5">
      <AppMode app={app}>
        <a href={app.url} target="_blank" rel="noreferrer" className="group hit flex min-w-0 items-center gap-1.5 font-medium">
          <span className="truncate underline-offset-3 group-hover:underline">{app.name}</span>
          <ExternalLink className="size-3.5 shrink-0 text-muted-foreground" />
        </a>
        {KIND[app.kind] && <Badge variant="outline">{KIND[app.kind]}</Badge>}
      </AppMode>
      <div className="flex flex-wrap items-center gap-1.5">
        {app.members.map((m) => (
          <PersonChip
            key={m.discordId} name={m.name} avatar={m.avatar} id={m.discordId} disabled={pending} removeLabel={a.remove(m.name)}
            onRemove={async () => {
              if (await ask.confirm({ title: a.revokeTitle(m.name, app.name), action: a.revoke, danger: true })) run(() => revokeAction(m.discordId, app.slug));
            }}
          />
        ))}
        {app.members.length === 0 && <span className="mr-1 text-muted-foreground">{a.adminsOnly}</span>}
        <UserPicker
          disabled={pending} exclude={app.members.map((m) => m.discordId)}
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
