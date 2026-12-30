import { useState } from "react";
import { ChevronRight, Eye, Inbox, LayoutGrid } from "lucide-react";
import { Link, usePage } from "@/lib/nav";
import { appHost, type App, type User } from "@/lib/types";
import { Shell } from "@/components/header";
import { PageHeader } from "@/components/page-header";
import { ServiceStatus } from "@/components/service-status";
import { ServiceIcon } from "@/components/ui/avatar";
import { buttonVariants } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { SearchInput } from "@/components/ui/input";
import { EmptyState, Notice } from "@/components/ui/states";
import { useT } from "@/lib/i18n";
import { cn } from "@/lib/utils";

export type HomeData = {
  /** Compte affiché : soi-même, ou celui de l'aperçu « voir en tant que » (admins, ?as=) */
  user: User;
  preview: boolean;
  apps: App[];
  mailboxes: { address: string; login: boolean }[];
};

/** Below, everything is in sight: a search field would only be in the way */
const SEARCH_FROM = 10;

export default function Home() {
  const t = useT().home;
  const { me, data } = usePage<HomeData>();
  const { user, preview, apps, mailboxes } = data;
  const [q, setQ] = useState("");
  // Cartes des boîtes → page Mail du hub (pas en aperçu : on y verrait ses propres boîtes, pas celles du compte affiché)
  const webmail = !!me.webmail && !preview;
  const about = (app: App) => app.description || t.descriptions[app.slug] || "";
  const s = q.trim().toLowerCase();
  const shown = apps.filter((a) => !s || [a.name, about(a), appHost(a) ?? ""].some((x) => x.toLowerCase().includes(s)));

  return (
    <Shell user={me}>
      {preview && (
        <Notice tone="warning" icon={Eye} className="mb-6" action={<Link href="/admin/users" className={buttonVariants({ variant: "outline", size: "sm" })}>{t.leavePreview}</Link>}>
          {t.preview(<strong key="name" className="font-semibold">{user.name}</strong>)}
        </Notice>
      )}
      <PageHeader
        title={preview ? t.servicesOf(user.name) : t.services}
        actions={apps.length >= SEARCH_FROM && <SearchInput value={q} onChange={setQ} placeholder={t.search} className="w-full sm:w-64" />}
      />
      {apps.length === 0 ? (
        <Card><EmptyState icon={LayoutGrid} title={t.noServices} hint={t.noServicesHint} /></Card>
      ) : shown.length === 0 ? (
        <Card><EmptyState title={t.noMatch(q.trim())} /></Card>
      ) : (
        <ul className="grid gap-3 sm:grid-cols-2 sm:gap-4 lg:grid-cols-3">
          {shown.map((app) => (
            <li key={app.slug} className="min-w-0">
              <a href={app.launchUrl} target="_blank" rel="noreferrer" className="block h-full rounded-xl">
                <Card className="flex h-full gap-3.5 p-4 transition-colors hover:border-input hover:bg-muted/40">
                  <ServiceIcon slug={app.slug} name={app.name} />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-3">
                      <h2 className="min-w-0 flex-1 truncate font-medium" title={app.name}>{app.name}</h2>
                      <ServiceStatus slug={app.slug} />
                    </div>
                    {about(app) && <p className="mt-0.5 line-clamp-2 text-muted-foreground">{about(app)}</p>}
                    <p className="mt-1 truncate text-xs text-muted-foreground">{appHost(app)}</p>
                  </div>
                </Card>
              </a>
            </li>
          ))}
        </ul>
      )}
      {mailboxes.length > 0 && (
        <section className="mt-10">
          <h2 className="mb-3 text-base font-semibold">{t.mailboxes}</h2>
          <Card className="divide-y overflow-hidden">
            {mailboxes.map((m) => {
              const row = (
                <>
                  <Inbox className="size-4 shrink-0 text-muted-foreground" />
                  <span className="min-w-0 truncate">{m.address}</span>
                  <span className="ml-auto hidden shrink-0 text-muted-foreground sm:block">{m.login ? t.loginBox : t.otherBox}</span>
                  {webmail && <ChevronRight className="size-4 shrink-0 text-muted-foreground max-sm:ml-auto" />}
                </>
              );
              const cls = "flex min-h-12 items-center gap-3 px-4 py-2";
              return webmail
                ? <Link key={m.address} href="/mail" className={cn(cls, "outline-offset-[-2px] transition-colors hover:bg-muted/40")}>{row}</Link>
                : <div key={m.address} className={cls}>{row}</div>;
            })}
          </Card>
        </section>
      )}
    </Shell>
  );
}
