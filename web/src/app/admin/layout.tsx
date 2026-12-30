import { Outlet, useMatches, useRouteError } from "react-router";
import { AlertTriangle } from "lucide-react";
import { Shell } from "@/components/header";
import { UsersProvider } from "@/components/user-picker";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { lastPage, type Page } from "@/lib/api";
import { useT } from "@/lib/i18n";
import { AdminNav } from "./nav";

/** Layout admin : utilisateur et comptes des sélecteurs viennent des données de la page affichée */
export function AdminLayout() {
  const t = useT();
  const matches = useMatches();
  const page = (matches[matches.length - 1]?.data as Page<unknown> | undefined) ?? lastPage();
  if (!page) return <Outlet />;
  return (
    <Shell user={page.me}>
      <div className="mb-6">
        <h1 className="text-2xl font-semibold tracking-tight">{t.admin.title}</h1>
        <p className="text-sm text-muted-foreground">{t.admin.subtitle}</p>
      </div>
      <AdminNav idLists={!!page.idLists} />
      <UsersProvider users={page.users ?? []}>
        <div className="mt-6"><Outlet /></div>
      </UsersProvider>
    </Shell>
  );
}

/** Erreur d'une page admin (agent ou serveur d'identité injoignable), affichée dans le layout */
export function AdminError() {
  const t = useT();
  const error = useRouteError() as Error | undefined;
  return (
    <Card className="flex flex-col items-center gap-3 p-10 text-center">
      <AlertTriangle className="size-6 text-warning" />
      <p className="font-medium">{t.errors.loadFailed}</p>
      <p className="max-w-md text-sm text-muted-foreground">{error?.message || t.errors.serverDetail}</p>
      <Button variant="outline" onClick={() => window.location.reload()}>{t.common.retry}</Button>
    </Card>
  );
}
