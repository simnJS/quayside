import { useEffect } from "react";
import { isRouteErrorResponse, useRouteError } from "react-router";
import { HttpError } from "@/lib/api";
import { useT } from "@/lib/i18n";

/** Page 404 par défaut de Next.js, reproduite à l'identique (texte traduit) */
export function NotFound() {
  const t = useT();
  return (
    <div
      style={{
        fontFamily: 'system-ui,"Segoe UI",Roboto,Helvetica,Arial,sans-serif,"Apple Color Emoji","Segoe UI Emoji"',
        height: "100vh", textAlign: "center", display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center",
      }}
    >
      <div>
        <style>{`body{color:#000;background:#fff;margin:0}.next-error-h1{border-right:1px solid rgba(0,0,0,.3)}@media (prefers-color-scheme:dark){body{color:#fff;background:#000}.next-error-h1{border-right:1px solid rgba(255,255,255,.3)}}`}</style>
        <h1 className="next-error-h1" style={{ display: "inline-block", margin: "0 20px 0 0", padding: "0 23px 0 0", fontSize: 24, fontWeight: 500, verticalAlign: "top", lineHeight: "49px" }}>
          404
        </h1>
        <div style={{ display: "inline-block" }}>
          <h2 style={{ fontSize: 14, fontWeight: 400, lineHeight: "49px", margin: 0 }}>{t.errors.notFound}</h2>
        </div>
      </div>
    </div>
  );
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
  return (
    <div className="grid min-h-dvh place-items-center px-4 text-center">
      <div>
        <p className="font-medium">{t.errors.loadFailed}</p>
        <p className="mt-1 text-sm text-muted-foreground">{error instanceof Error ? error.message : t.errors.server}</p>
      </div>
    </div>
  );
}
