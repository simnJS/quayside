import { useEffect, useRef, useState } from "react";
import { useRouter } from "@/lib/nav";
import { CheckCircle2, CircleDashed, ExternalLink, Loader2, Rocket, Undo2, Webhook, XCircle } from "lucide-react";
import { appBuildLog, appDeploy, appDetail, appRollback, appWebhookInstall } from "../actions";
import { ask } from "@/components/ask";
import { useAction } from "@/components/use-action";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { codeClass } from "@/components/ui/code";
import { MenuItem, MoreMenu } from "@/components/ui/menu";
import { EmptyState, Skeleton } from "@/components/ui/states";
import { timeAgo, useT, type Messages } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import type { AppDetail, Build } from "@/lib/types";

const ACTIVE = new Set<Build["status"]>(["en attente", "en cours"]);

function StatusIcon({ status }: { status: Build["status"] }) {
  if (status === "déployé") return <CheckCircle2 className="size-4 shrink-0 text-success-text" />;
  if (status === "échec") return <XCircle className="size-4 shrink-0 text-destructive-text" />;
  if (status === "en cours") return <Loader2 className="size-4 shrink-0 animate-spin text-link" />;
  return <CircleDashed className="size-4 shrink-0 text-muted-foreground" />;
}

// Raison écrite par l'agent : « création », « manuel », « push de … », « retour arrière vers … »
function reason(r: string, t: Messages["stacks"]["deploys"]) {
  if (r === "création") return t.created;
  if (r === "manuel") return t.manual;
  let m = /^push de (.+)$/.exec(r);
  if (m) return t.pushBy(m[1]);
  m = /^retour arrière vers (.+)$/.exec(r);
  if (m) return t.rollbackTo(m[1]);
  return r;
}

function duration(b: Build) {
  if (!b.startedAt) return "";
  const s = Math.round(((b.endedAt ? new Date(b.endedAt) : new Date()).getTime() - new Date(b.startedAt).getTime()) / 1000);
  return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`;
}

export function Deployments({ name }: { name: string }) {
  const t = useT().stacks.deploys;
  const router = useRouter();
  const { pending, run } = useAction();
  const [app, setApp] = useState<AppDetail | null>(null);
  const [selected, setSelected] = useState<string | null>(null);

  useEffect(() => {
    let stop = false;
    const load = async () => {
      try {
        const a = await appDetail(name);
        if (stop) return;
        setApp(a);
        setSelected((s) => s ?? a.builds[0]?.id ?? null);
      } catch { /* agent momentanément indisponible : prochain essai */ }
    };
    load();
    const id = setInterval(load, 3000);
    return () => { stop = true; clearInterval(id); };
  }, [name]);

  if (!app) return <Card role="status" aria-label={t.loading} className="grid gap-3 p-5"><Skeleton className="h-4 w-56" /><Skeleton className="h-4 w-80 max-w-full" /><Skeleton className="mt-3 h-40 w-full" /></Card>;
  const busy = app.builds.some((b) => ACTIVE.has(b.status));
  const repoUrl = `https://github.com/${app.repo}`;
  const build = app.builds.find((b) => b.id === selected) ?? null;

  return (
    <div className="grid gap-4">
      <Card className="flex flex-wrap items-center gap-x-6 gap-y-3 px-4 py-3.5 sm:px-5">
        <div className="min-w-0 flex-1 basis-72">
          <a href={repoUrl} target="_blank" rel="noreferrer" className="inline-flex max-w-full items-center gap-1.5 font-medium underline-offset-3 hover:underline">
            <span className="truncate">{app.repo}</span> <ExternalLink className="size-3.5 shrink-0 text-muted-foreground" />
          </a>
          <p className="mt-0.5 text-muted-foreground">
            {t.autoDeploy(<code key="branch" className="font-mono text-xs">{app.branch}</code>)}
            {app.dockerfile !== "Dockerfile" && <> · <code className="font-mono text-xs">{app.dockerfile}</code></>}
            {app.current && app.current !== "pending" && <> · {t.liveAt} <code className="font-mono text-xs">{app.current}</code></>}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button loading={pending || busy} onClick={() => run(() => appDeploy(name), () => setSelected(null))}><Rocket /> {busy ? t.deploying : t.deployLatest}</Button>
          <MoreMenu label={t.more} disabled={pending} className="size-9 border border-input bg-card">
            <MenuItem icon={Webhook} onSelect={() => run(() => appWebhookInstall(name))}>
              <span>{t.reinstall}<span className="block text-xs text-muted-foreground">{t.reinstallHint}</span></span>
            </MenuItem>
          </MoreMenu>
        </div>
      </Card>
      {app.builds.length === 0 ? <Card><EmptyState icon={Rocket} title={t.none} hint={t.noneHint} /></Card> : (
        <div className="grid items-start gap-4 xl:grid-cols-[20rem_minmax(0,1fr)]">
          <Card className="max-h-[40vh] divide-y overflow-y-auto xl:max-h-[70vh]">
            {app.builds.map((b) => (
              <button key={b.id} type="button" onClick={() => setSelected(b.id)} aria-pressed={selected === b.id}
                className={cn("flex w-full gap-2.5 px-4 py-2.5 text-left outline-offset-[-2px] transition-colors hover:bg-muted/40 [&>svg]:mt-0.5", selected === b.id && "bg-muted hover:bg-muted")}>
                <StatusIcon status={b.status} />
                <span className="grid min-w-0 flex-1 gap-0.5">
                  <span className="flex min-w-0 items-center gap-2">
                    <span className="truncate font-medium">{b.message ?? reason(b.reason, t)}</span>
                    {app.current === b.tag && b.status === "déployé" && <Badge variant="success" className="ml-auto">{t.live}</Badge>}
                  </span>
                  <span className="truncate text-xs text-muted-foreground">{[timeAgo(b.queuedAt), b.message && reason(b.reason, t), b.author, duration(b)].filter(Boolean).join(" · ")}</span>
                </span>
              </button>
            ))}
          </Card>
          {build && (
            <BuildLog
              name={name} build={build} commitUrl={build.sha ? `${repoUrl}/commit/${build.sha}` : null} pending={pending}
              onRollback={build.status === "déployé" && build.tag && build.tag !== app.current ? async () => {
                if (await ask.confirm({ title: t.rollbackTitle(build.tag!), text: build.message ?? undefined, action: t.rollback })) run(() => appRollback(name, build.id), () => router.refresh());
              } : undefined}
            />
          )}
        </div>
      )}
    </div>
  );
}

function BuildLog({ name, build, commitUrl, onRollback, pending }: { name: string; build: Build; commitUrl: string | null; onRollback?: () => void; pending: boolean }) {
  const t = useT().stacks.deploys;
  const [text, setText] = useState("");
  const offset = useRef(0);
  const box = useRef<HTMLPreElement>(null);
  const status = useRef(build.status);
  status.current = build.status;
  const id = build.id;

  useEffect(() => {
    let stop = false;
    offset.current = 0;
    setText("");
    const tick = async () => {
      const r = await appBuildLog(name, id, offset.current).catch(() => null);
      if (stop || !r) return;
      if (r.text) {
        offset.current = r.offset;
        setText((t) => (t + r.text).slice(-300_000));
      }
    };
    tick();
    const timer = setInterval(() => { if (ACTIVE.has(status.current)) tick(); }, 1500);
    // Une dernière lecture quand le build vient de se terminer
    const final = setInterval(() => { if (!ACTIVE.has(status.current)) tick(); }, 6000);
    return () => { stop = true; clearInterval(timer); clearInterval(final); };
  }, [name, id]);

  useEffect(() => {
    if (box.current) box.current.scrollTop = box.current.scrollHeight;
  }, [text]);

  return (
    <Card className="overflow-hidden">
      <div className="flex min-h-13 flex-wrap items-center gap-x-3 gap-y-2 border-b px-4 py-2">
        <span className="flex items-center gap-2 font-medium"><StatusIcon status={build.status} /> {t.status[build.status]}</span>
        {build.sha && commitUrl && (
          <a href={commitUrl} target="_blank" rel="noreferrer" className="flex items-center gap-1 font-mono text-xs text-muted-foreground underline-offset-3 hover:text-foreground hover:underline">{build.sha.slice(0, 7)} <ExternalLink className="size-3" /></a>
        )}
        {onRollback && <Button size="sm" variant="outline" className="ml-auto" disabled={pending} onClick={onRollback}><Undo2 /> {t.rollback}</Button>}
        {build.error && <p className="w-full break-words text-destructive-text">{build.error}</p>}
      </div>
      <pre ref={box} tabIndex={0} aria-label={t.log} className={cn(codeClass, "h-[60vh] overflow-auto px-4 py-3 break-all whitespace-pre-wrap -outline-offset-2")}>
        {text || <span className="font-sans text-sm text-muted-foreground">{ACTIVE.has(build.status) ? t.waiting : t.noLog}</span>}
      </pre>
    </Card>
  );
}
