import { useState } from "react";
import { Boxes, CloudDownload, Plus, RefreshCw, RotateCw, X } from "lucide-react";
import { stackAction } from "../actions";
import { ask } from "@/components/ask";
import { PageHeader } from "@/components/page-header";
import { StatusDot } from "@/components/status-dot";
import { useAction } from "@/components/use-action";
import { Badge } from "@/components/ui/badge";
import { buttonVariants, IconButton } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { codeClass } from "@/components/ui/code";
import { MenuItem, MoreMenu } from "@/components/ui/menu";
import { EmptyState } from "@/components/ui/states";
import { dockerStatus } from "@/lib/docker";
import { useT } from "@/lib/i18n";
import { Link, useRouter } from "@/lib/nav";
import type { Stack, StackContainer } from "@/lib/types";
import { cn } from "@/lib/utils";

export const isFine = (c: Pick<StackContainer, "state" | "health">) => c.state === "running" && c.health !== "unhealthy";

export function StacksPanel({ stacks }: { stacks: Stack[] }) {
  const t = useT().stacks;
  const all = stacks.flatMap((s) => s.containers);
  const add = <Link href="/admin/stacks/new" className={buttonVariants()}><Plus /> {t.newStack}</Link>;
  return (
    <>
      <PageHeader
        title={t.title} description={t.panel.summary(stacks.length, all.filter((c) => c.state === "running").length, all.length)}
        actions={<><RefreshButton />{add}</>}
      />
      <Card>
        {stacks.length === 0
          ? <EmptyState icon={Boxes} title={t.panel.empty} hint={t.panel.emptyHint} action={add} />
          : <ul className="divide-y">{stacks.map((s) => <StackRow key={s.name} stack={s} />)}</ul>}
      </Card>
    </>
  );
}

export function RefreshButton() {
  const t = useT().common;
  const router = useRouter();
  const [spinning, setSpinning] = useState(false);
  return (
    <IconButton label={t.refresh} disabled={spinning} className="size-9 max-sm:order-last"
      onClick={() => { setSpinning(true); router.refresh(); setTimeout(() => setSpinning(false), 800); }}>
      <RefreshCw className={cn(spinning && "animate-spin")} />
    </IconButton>
  );
}

function StackRow({ stack }: { stack: Stack }) {
  const t = useT().stacks;
  const { pending, run } = useAction();
  const [log, setLog] = useState<string | null>(null);
  const total = stack.containers.length;
  const running = stack.containers.filter((c) => c.state === "running").length;
  const failing = stack.containers.filter((c) => !isFine(c));
  return (
    <li>
      <div className="relative flex items-center gap-3 px-4 py-3 transition-colors hover:bg-muted/40 sm:px-5">
        <StatusDot up={failing.length === 0} pending={total === 0} />
        <div className="min-w-0 flex-1">
          <div className="flex min-w-0 items-center gap-2">
            {/* The whole row leads to the stack */}
            <Link href={`/admin/stacks/${stack.name}`} className="truncate font-medium outline-none after:absolute after:inset-0 focus-visible:after:outline-2 focus-visible:after:-outline-offset-2 focus-visible:after:outline-ring" title={stack.name}>{stack.name}</Link>
            {stack.deployable && <Badge variant="outline">{t.panel.autoDeploy}</Badge>}
          </div>
          {total > 1 && <p className="truncate text-xs text-muted-foreground">{stack.containers.map((c) => c.service).join(", ")}</p>}
          {failing.map((c) => <p key={c.name} className="truncate text-xs text-destructive-text" title={c.status}>{total > 1 && `${c.service} · `}{dockerStatus(c.status)}</p>)}
        </div>
        <span className="shrink-0 text-right text-muted-foreground tabular-nums">
          {total === 0 ? t.panel.noContainers : t.panel.running(running, total)}
          {total === 1 && failing.length === 0 && <span className="block text-xs">{dockerStatus(stack.containers[0].status)}</span>}
        </span>
        <span className="relative z-10">
          <MoreMenu label={t.panel.actionsFor(stack.name)} loading={pending}>
            <MenuItem icon={RotateCw} onSelect={async () => {
              if (await ask.confirm({ title: t.restartTitle(stack.name), text: t.restartText, action: t.restart })) run(() => stackAction(stack.name, "restart"));
            }}>{t.restart}</MenuItem>
            {stack.deployable && (
              <MenuItem icon={CloudDownload} onSelect={async () => {
                if (await ask.confirm({ title: t.updateTitle(stack.name), text: t.updateText, action: t.update })) run(() => stackAction(stack.name, "deploy"), (r) => setLog(r.log ?? null));
              }}>{t.update}</MenuItem>
            )}
          </MoreMenu>
        </span>
      </div>
      {log && (
        <div className="relative border-t">
          <pre tabIndex={0} aria-label={t.panel.output} className={cn(codeClass, "max-h-56 overflow-auto px-4 py-3 pr-14 whitespace-pre-wrap sm:px-5")}>{log}</pre>
          <IconButton label={t.panel.closeOutput} onClick={() => setLog(null)} className="absolute top-2 right-4"><X /></IconButton>
        </div>
      )}
    </li>
  );
}
