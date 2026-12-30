import { Outlet, useMatches, useRouteError } from "react-router";
import { AlertTriangle } from "lucide-react";
import { Shell } from "@/components/header";
import { UsersProvider } from "@/components/user-picker";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/states";
import { lastPage, type Page } from "@/lib/api";
import { useT } from "@/lib/i18n";
import { AdminNav } from "./nav";

/** Layout admin : utilisateur et comptes des sélecteurs viennent des données de la page affichée */
export function AdminLayout() {
  const matches = useMatches();
  const page = (matches[matches.length - 1]?.data as Page<unknown> | undefined) ?? lastPage();
  if (!page) return <Outlet />;
  return (
    <Shell user={page.me}>
      <div className="lg:grid lg:grid-cols-[11rem_minmax(0,1fr)] lg:gap-10">
        <AdminNav idLists={!!page.idLists} />
        <UsersProvider users={page.users ?? []}>
          <div className="min-w-0"><Outlet /></div>
        </UsersProvider>
      </div>
    </Shell>
  );
}

/** Erreur d'une page admin (agent ou serveur d'identité injoignable), affichée dans le layout */
export function AdminError() {
  const t = useT();
  const error = useRouteError() as Error | undefined;
  return (
    <Card role="alert">
      <EmptyState
        icon={AlertTriangle} title={t.errors.loadFailed} hint={error?.message || t.errors.serverDetail}
        action={<Button variant="outline" onClick={() => window.location.reload()}>{t.common.retry}</Button>}
      />
    </Card>
  );
}
