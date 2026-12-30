import { useEffect } from "react";
import { TriangleAlert } from "lucide-react";
import { isRouteErrorResponse, useRouteError } from "react-router";
import { buttonVariants, Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/states";
import { Shell } from "@/components/header";
import { HttpError, lastPage } from "@/lib/api";
import { useT } from "@/lib/i18n";
import { site } from "@/lib/site";

function Message({ code, title, text, action }: { code?: string; title: string; text: string; action: React.ReactNode }) {
  return (
    <main className="grid min-h-dvh place-items-center px-4 text-center">
      <div>
        <img src="/icon.svg" alt="" className="mx-auto mb-6 size-10" />
        {code && <p className="mb-1 text-sm text-muted-foreground">{code}</p>}
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        <p className="mx-auto mt-1.5 max-w-sm text-pretty text-muted-foreground">{text}</p>
        <div className="mt-6">{action}</div>
      </div>
    </main>
  );
}

export function NotFound() {
  const t = useT().errors;
  // Plain link: the server then sends to the sign-in page whoever is not signed in
  return <Message code="404" title={t.notFound} text={t.notFoundHint} action={<a href="/" className={buttonVariants({ variant: "outline" })}>{t.backHome(site.name)}</a>} />;
}

/** Erreur hors admin : 404 comme Next, sinon message d'erreur serveur */
export function RootError() {
  const t = useT();
  const error = useRouteError();
  const status = error instanceof HttpError ? error.status : isRouteErrorResponse(error) ? error.status : 500;
  // notFound() d'une page (stack inconnue) : titre par défaut de Next
  useEffect(() => {
    if (status === 404) document.title = t.errors.notFoundTitle;
  }, [status, t]);
  if (status === 404) return <NotFound />;
  const text = error instanceof Error ? error.message : t.errors.server;
  const retry = <Button variant="outline" onClick={() => window.location.reload()}>{t.common.retry}</Button>;
  // The way to the other sections stays, once someone is known to be signed in
  const me = lastPage()?.me;
  if (!me) return <Message title={t.errors.loadFailed} text={text} action={retry} />;
  return (
    <Shell user={me}>
      <Card><EmptyState icon={TriangleAlert} title={t.errors.loadFailed} hint={text} action={retry} /></Card>
    </Shell>
  );
}
