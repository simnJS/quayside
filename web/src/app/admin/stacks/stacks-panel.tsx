import { Link } from "@/lib/nav";
import { useState } from "react";
import { useRouter } from "@/lib/nav";
import { ChevronRight, CloudDownload, Loader2, Plus, RefreshCw, RotateCw } from "lucide-react";
import { stackAction } from "../actions";
import { useAction } from "@/components/use-action";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { StatusDot } from "@/components/status-dot";
import type { Stack } from "@/lib/types";
import { dockerStatus, shortImage } from "@/lib/docker";
import { useT } from "@/lib/i18n";

export function StacksPanel({ stacks }: { stacks: Stack[] }) {
  const t = useT();
  const router = useRouter();
  const [refreshing, setRefreshing] = useState(false);
  const total = stacks.flatMap((s) => s.containers);
  const running = total.filter((c) => c.state === "running").length;
  return (
    <>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-muted-foreground">
          {t.stacks.panel.summary(stacks.length, <span key="running" className="text-foreground">{running}</span>, total.length)}
        </p>
        <div className="flex gap-2">
          <Link href="/admin/stacks/new" className="inline-flex h-8 items-center gap-1.5 rounded-md bg-primary px-3 text-xs font-medium whitespace-nowrap text-primary-foreground hover:bg-primary/90 [&_svg]:size-4">
            <Plus /> {t.stacks.newStack}
          </Link>
          <Button variant="outline" size="sm" disabled={refreshing} aria-label={t.stacks.refresh} title={t.stacks.refresh}
            onClick={() => { setRefreshing(true); router.refresh(); setTimeout(() => setRefreshing(false), 800); }}>
            <RefreshCw className={refreshing ? "animate-spin" : ""} /> <span className="hidden sm:inline">{t.stacks.refresh}</span>
          </Button>
        </div>
      </div>
      <div className="grid gap-4 md:grid-cols-2 [&>*]:min-w-0">
        {stacks.map((s) => <StackCard key={s.name} stack={s} />)}
      </div>
    </>
  );
}

function StackCard({ stack }: { stack: Stack }) {
  const t = useT();
  const { pending, run } = useAction();
  const [log, setLog] = useState<string | null>(null);
  const healthy = stack.containers.length > 0 && stack.containers.every((c) => c.state === "running" && c.health !== "unhealthy");
  return (
    <Card className="min-w-0 p-4">
      <div className="flex items-center gap-2 sm:gap-3">
        <StatusDot up={healthy} pending={stack.containers.length === 0} />
        <Link href={`/admin/stacks/${stack.name}`} className="group flex min-w-0 items-center gap-1 font-medium hover:text-primary" title={stack.name}>
          <h3 className="truncate">{stack.name}</h3>
          <ChevronRight className="size-4 shrink-0 text-muted-foreground transition group-hover:translate-x-0.5" />
        </Link>
        {stack.deployable && <Badge variant="outline" className="hidden shrink-0 sm:inline-flex">auto-deploy</Badge>}
        <div className="ml-auto flex shrink-0 gap-1">
          {stack.deployable && (
            <Button variant="ghost" size="sm" disabled={pending} aria-label={t.stacks.deploy} title={t.stacks.panel.deployTitle}
              onClick={() => confirm(t.stacks.panel.confirmDeploy(stack.name)) &&
                run(() => stackAction(stack.name, "deploy"), (r) => setLog(r.log ?? null))}>
              <CloudDownload /> <span className="hidden sm:inline">{t.stacks.deploy}</span>
            </Button>
          )}
          <Button variant="ghost" size="sm" disabled={pending} aria-label={t.stacks.restart} title={t.stacks.panel.restartAllTitle}
            onClick={() => confirm(t.stacks.panel.confirmRestartAll(stack.name)) && run(() => stackAction(stack.name, "restart"))}>
            {pending ? <Loader2 className="animate-spin" /> : <RotateCw />} <span className="hidden sm:inline">{t.stacks.restart}</span>
          </Button>
        </div>
      </div>
      <ul className="mt-3 grid gap-1.5">
        {stack.containers.map((c) => (
          <li key={c.name} className="flex min-w-0 items-center gap-2 rounded-md bg-muted/50 px-2.5 py-1.5 text-xs">
            <StatusDot up={c.state === "running" && c.health !== "unhealthy"} />
            <span className="min-w-0 truncate font-medium sm:max-w-[45%] sm:shrink-0" title={c.name}>{c.name}</span>
            <span className="hidden min-w-0 flex-1 truncate font-mono text-muted-foreground sm:block" title={c.image}>{shortImage(c.image)}</span>
            <span className="ml-auto shrink-0 pl-1 whitespace-nowrap text-muted-foreground" title={c.status}>{dockerStatus(c.status)}</span>
          </li>
        ))}
        {stack.containers.length === 0 && <li className="text-xs text-muted-foreground">{t.stacks.panel.noContainers}</li>}
      </ul>
      {log && <pre className="mt-3 max-h-48 overflow-auto rounded-md bg-muted p-2 font-mono text-[11px] whitespace-pre-wrap">{log}</pre>}
    </Card>
  );
}
