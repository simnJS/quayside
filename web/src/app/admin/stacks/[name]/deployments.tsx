import { useEffect, useRef, useState } from "react";
import { useRouter } from "@/lib/nav";
import { CheckCircle2, CircleDashed, ExternalLink, GitBranch, GitCommitHorizontal, Loader2, Rocket, Undo2, Webhook, XCircle } from "lucide-react";
import { appBuildLog, appDeploy, appDetail, appRollback, appWebhookInstall } from "../actions";
import { useAction } from "@/components/use-action";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { timeAgo, useT, type Messages } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import type { AppDetail, Build } from "@/lib/types";

const ACTIVE = new Set<Build["status"]>(["en attente", "en cours"]);

function StatusIcon({ status }: { status: Build["status"] }) {
  if (status === "déployé") return <CheckCircle2 className="size-4 text-success" />;
  if (status === "échec") return <XCircle className="size-4 text-destructive" />;
  if (status === "en cours") return <Loader2 className="size-4 animate-spin text-primary" />;
  return <CircleDashed className="size-4 text-muted-foreground" />;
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
  const t = useT();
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

  if (!app) return <Card className="flex items-center gap-2 p-6 text-sm text-muted-foreground"><Loader2 className="size-4 animate-spin" /> {t.stacks.deploys.loading}</Card>;
  const busy = app.builds.some((b) => ACTIVE.has(b.status));
  const repoUrl = `https://github.com/${app.repo}`;

  return (
    <div className="grid gap-4 lg:grid-cols-[380px_minmax(0,1fr)] [&>*]:min-w-0">
      <div className="grid h-fit gap-3">
        <Card className="grid gap-2 p-4 text-sm">
          <a href={repoUrl} target="_blank" rel="noreferrer" className="flex items-center gap-2 font-mono hover:text-primary">
            <GitBranch className="size-4" /> {app.repo} <ExternalLink className="size-3" />
          </a>
          <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
            <Badge variant="outline">{app.branch}</Badge>
            <span>{app.dockerfile}</span>
            {app.current && app.current !== "pending" && <span>· {t.stacks.deploys.liveAt} <code>{app.current}</code></span>}
          </div>
          <div className="flex items-center gap-2 text-xs text-muted-foreground">
            <Webhook className="size-3.5" /> {t.stacks.deploys.autoDeploy(<code key="branch">{app.branch}</code>)}
            <Button size="sm" variant="ghost" className="ml-auto h-6 px-2 text-xs" disabled={pending}
              title={t.stacks.deploys.reinstallTitle}
              onClick={() => run(() => appWebhookInstall(name))}>{t.stacks.deploys.reinstall}</Button>
          </div>
          <Button disabled={pending || busy} className="mt-1"
            onClick={() => run(() => appDeploy(name), () => setSelected(null))}>
            {busy ? <><Loader2 className="animate-spin" /> {t.stacks.deploys.deploying}</> : <><Rocket /> {t.stacks.deploys.deployLatest}</>}
          </Button>
        </Card>
        <Card className="divide-y overflow-hidden">
          {app.builds.map((b) => {
            const live = app.current === b.tag && b.status === "déployé";
            return (
              <button key={b.id} type="button" onClick={() => setSelected(b.id)}
                className={cn("grid w-full min-w-0 cursor-pointer gap-1 px-3 py-2.5 text-left text-sm hover:bg-muted/50 [&>*]:min-w-0", selected === b.id && "bg-muted")}>
                <div className="flex min-w-0 items-center gap-2">
                  <StatusIcon status={b.status} />
                  <span className="truncate font-medium">{b.message ?? reason(b.reason, t.stacks.deploys)}</span>
                  {live && <Badge variant="success" className="ml-auto shrink-0">{t.stacks.deploys.live}</Badge>}
                </div>
                <div className="flex flex-wrap items-center gap-x-2 text-xs text-muted-foreground">
                  {b.sha && (
                    <a href={`${repoUrl}/commit/${b.sha}`} target="_blank" rel="noreferrer" onClick={(e) => e.stopPropagation()}
                      className="flex items-center gap-0.5 font-mono hover:text-foreground"><GitCommitHorizontal className="size-3" />{b.sha.slice(0, 7)}</a>
                  )}
                  <span>{reason(b.reason, t.stacks.deploys)}</span>
                  {b.author && <span>· {b.author}</span>}
                  <span>· {timeAgo(b.queuedAt)}</span>
                  {duration(b) && <span>· {duration(b)}</span>}
                </div>
              </button>
            );
          })}
          {app.builds.length === 0 && <p className="p-4 text-sm text-muted-foreground">{t.stacks.deploys.none}</p>}
        </Card>
      </div>
      {selected && (
        <BuildLog
          name={name}
          build={app.builds.find((b) => b.id === selected) ?? null}
          canRollback={(b) => b.status === "déployé" && !!b.tag && b.tag !== app.current}
          onRollback={(b) => confirm(t.stacks.deploys.confirmRollback(b.tag, b.message)) &&
            run(() => appRollback(name, b.id), () => router.refresh())}
          pending={pending}
        />
      )}
    </div>
  );
}

function BuildLog({ name, build, canRollback, onRollback, pending }: {
  name: string; build: Build | null; canRollback: (b: Build) => boolean; onRollback: (b: Build) => void; pending: boolean;
}) {
  const t = useT();
  const [text, setText] = useState("");
  const offset = useRef(0);
  const box = useRef<HTMLPreElement>(null);
  const status = useRef(build?.status);
  status.current = build?.status;
  const id = build?.id;

  useEffect(() => {
    if (!id) return;
    let stop = false;
    offset.current = 0;
    setText("");
    const tick = async () => {
      const r = await appBuildLog(name, id, offset.current);
      if (stop) return;
      if (r.text) {
        offset.current = r.offset;
        setText((t) => (t + r.text).slice(-300_000));
      }
    };
    tick();
    const timer = setInterval(() => { if (status.current && ACTIVE.has(status.current)) tick(); }, 1500);
    // Une dernière lecture quand le build vient de se terminer
    const final = setInterval(() => { if (status.current && !ACTIVE.has(status.current)) tick(); }, 6000);
    return () => { stop = true; clearInterval(timer); clearInterval(final); };
  }, [name, id]);

  useEffect(() => {
    if (box.current) box.current.scrollTop = box.current.scrollHeight;
  }, [text]);

  if (!build) return null;
  return (
    <Card className="overflow-hidden">
      <div className="flex flex-wrap items-center gap-2 border-b px-3 py-2 text-sm">
        <StatusIcon status={build.status} />
        <span className="font-medium">{t.stacks.deploys.status[build.status]}</span>
        {build.tag && <code className="text-xs text-muted-foreground">{build.tag}</code>}
        {build.error && <span className="truncate text-xs text-destructive">{build.error}</span>}
        {canRollback(build) && (
          <Button size="sm" variant="outline" className="ml-auto" disabled={pending} onClick={() => onRollback(build)}>
            <Undo2 /> {t.stacks.deploys.rollback}
          </Button>
        )}
      </div>
      <pre ref={box} className="h-[65vh] overflow-auto bg-[#0b0b10] p-3 font-mono text-[12px] leading-5 whitespace-pre-wrap break-all text-zinc-200">
        {text || (ACTIVE.has(build.status) ? t.stacks.deploys.waiting : t.stacks.deploys.noLog)}
      </pre>
    </Card>
  );
}
