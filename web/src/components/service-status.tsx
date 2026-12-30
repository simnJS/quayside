import { useEffect, useState } from "react";
import { useT } from "@/lib/i18n";
import { StatusDot } from "./status-dot";

type Status = { up: boolean; code: number | null; ms: number | null };

/** Statut d'un service de l'accueil, vérifié par le serveur (cache 60 s) ; « Vérification… » en attendant */
export function ServiceStatus({ slug }: { slug: string }) {
  const t = useT();
  const [s, setS] = useState<Status | null>(null);
  useEffect(() => {
    const ctrl = new AbortController();
    fetch(`/api/status/${encodeURIComponent(slug)}`, { signal: ctrl.signal, credentials: "same-origin" })
      .then((r) => (r.ok ? r.json() : { up: false, code: null, ms: null }))
      .then(setS)
      .catch(() => {});
    return () => ctrl.abort();
  }, [slug]);
  if (!s) return <ServiceStatusFallback />;
  return (
    <span className="flex items-center gap-2 text-xs text-muted-foreground" title={s.code ? `HTTP ${s.code}` : t.home.unreachable}>
      <StatusDot up={s.up} />
      {s.up ? t.home.online(s.ms) : t.home.offline}
    </span>
  );
}

export function ServiceStatusFallback() {
  const t = useT();
  return (
    <span className="flex items-center gap-2 text-xs text-muted-foreground">
      <StatusDot pending /> {t.home.checking}
    </span>
  );
}
