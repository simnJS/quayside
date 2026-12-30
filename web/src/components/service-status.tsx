import { useEffect, useState } from "react";
import { useT } from "@/lib/i18n";
import { StatusDot } from "./status-dot";

type Status = { up: boolean; code: number | null; ms: number | null };

/** State of a service of the home page, checked by the server (kept 60 s) */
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
  const detail = s ? [s.code ? `HTTP ${s.code}` : t.home.unreachable, s.ms !== null && `${s.ms} ms`].filter(Boolean).join(" · ") : undefined;
  return (
    <span className="flex shrink-0 items-center gap-1.5 text-xs text-muted-foreground" title={detail}>
      <StatusDot up={s?.up} pending={!s} />
      {!s ? t.home.checking : s.up ? t.home.online : <span className="text-destructive-text">{t.home.offline}</span>}
    </span>
  );
}
