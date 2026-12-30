import { ArrowUpRight, Eye, Inbox, X } from "lucide-react";
import { Link, usePage } from "@/lib/nav";
import { isAdmin, isLocalId, type App, type User } from "@/lib/types";
import { Shell } from "@/components/header";
import { Avatar } from "@/components/ui/avatar";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { ServiceIcon } from "@/components/service-icon";
import { ServiceStatus } from "@/components/service-status";
import { CopyButton } from "@/components/copy-button";
import { useT } from "@/lib/i18n";

export type HomeData = {
  /** Compte affiché : soi-même, ou celui de l'aperçu « voir en tant que » (admins, ?as=) */
  user: User;
  preview: boolean;
  apps: App[];
  mailboxes: { address: string; login: boolean }[];
};

export default function Home() {
  const t = useT();
  const { me, data } = usePage<HomeData>();
  const { user, preview, apps, mailboxes } = data;
  const admin = isAdmin(user);
  const handle = isLocalId(user.discordId) ? user.username : user.discordUsername;
  // Cartes des boîtes → page Mail du hub (pas en aperçu : on y verrait ses propres boîtes, pas celles du compte affiché)
  const webmail = !!me.webmail && !preview;

  return (
    <Shell user={me}>
      {preview && (
        <div className="mb-6 flex flex-wrap items-center gap-3 rounded-xl border border-warning/40 bg-warning/10 px-4 py-3 text-sm">
          <Eye className="size-4 text-warning" />
          <span>{t.home.preview(<strong key="name">{user.name}</strong>)}</span>
          <Link href="/admin/users" className="ml-auto flex items-center gap-1 rounded-md border bg-card px-2 py-1 text-xs hover:bg-muted">
            <X className="size-3" /> {t.home.leavePreview}
          </Link>
        </div>
      )}
      <section className="flex flex-col gap-6 sm:flex-row sm:items-center">
        <Avatar src={user.avatar} name={user.name} className="size-16 ring-4 ring-primary/20" />
        <div className="min-w-0">
          <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">{t.home.hello(user.name)}</h1>
          <div className="mt-2 flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
            {admin && <Badge variant="admin">Admin</Badge>}
            {handle && <span>@{handle}</span>}
            {!isLocalId(user.discordId) && (
              <span className="flex items-center gap-1 font-mono text-xs">
                ID {user.discordId} <CopyButton value={user.discordId} />
              </span>
            )}
            {user.mailbox && <Badge variant="outline">{user.mailbox}</Badge>}
          </div>
        </div>
      </section>

      <div className="mt-10 flex items-end justify-between">
        <div>
          <h2 className="text-lg font-semibold">{t.home.services}</h2>
          <p className="text-sm text-muted-foreground">
            {apps.length ? t.home.servicesCount(apps.length) : ""}
          </p>
        </div>
      </div>

      {apps.length === 0 ? (
        <Card className="mt-4 p-10 text-center">
          <p className="font-medium">{t.home.noServices}</p>
          <p className="mt-1 text-sm text-muted-foreground">{t.home.noServicesHint}</p>
        </Card>
      ) : (
        <div className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {apps.map((app) => (
            <a key={app.slug} href={app.launchUrl} target="_blank" rel="noreferrer" className="group">
              <Card className="relative h-full overflow-hidden p-5 transition hover:-translate-y-0.5 hover:border-primary/50 hover:shadow-lg hover:shadow-primary/10">
                <div className="flex items-start gap-4">
                  <span className="grid size-11 shrink-0 place-items-center rounded-lg bg-accent text-accent-foreground ring-1 ring-primary/15">
                    <ServiceIcon slug={app.slug} className="size-5" />
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1 font-medium">
                      <span className="truncate">{app.name}</span>
                      <ArrowUpRight className="size-4 shrink-0 text-muted-foreground opacity-0 transition group-hover:opacity-100" />
                    </div>
                    <p className="mt-0.5 truncate text-sm text-muted-foreground">
                      {app.description || t.home.descriptions[app.slug] || new URL(app.launchUrl).host}
                    </p>
                  </div>
                </div>
                <div className="mt-5 flex items-center justify-between gap-2">
                  <ServiceStatus slug={app.slug} />
                  <span className="truncate font-mono text-[11px] text-muted-foreground/70">{new URL(app.launchUrl).host}</span>
                </div>
              </Card>
            </a>
          ))}
        </div>
      )}
      {mailboxes.length > 0 && (
        <>
          <h2 className="mt-10 text-lg font-semibold">{t.home.mailboxes}</h2>
          <p className="text-sm text-muted-foreground">{t.home.mailboxesHint}</p>
          <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {mailboxes.map((m) => {
              const card = (
                <Card className={`flex items-center gap-3 p-4 transition ${webmail ? "hover:border-primary/50" : ""}`}>
                  <span className="grid size-9 place-items-center rounded-lg bg-accent text-accent-foreground"><Inbox className="size-4" /></span>
                  <div className="min-w-0 flex-1">
                    <div className="truncate font-medium">{m.address}</div>
                    <div className="text-xs text-muted-foreground">{m.login ? t.home.loginBox : t.home.otherBox}</div>
                  </div>
                  {webmail && <ArrowUpRight className="size-4 text-muted-foreground opacity-0 transition group-hover:opacity-100" />}
                </Card>
              );
              return webmail ? (
                <Link key={m.address} href="/mail" className="group">
                  {card}
                </Link>
              ) : (
                <div key={m.address}>{card}</div>
              );
            })}
          </div>
        </>
      )}
    </Shell>
  );
}
