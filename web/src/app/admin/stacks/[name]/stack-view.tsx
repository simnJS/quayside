import { Link } from "@/lib/nav";
import { useEffect, useMemo, useRef, useState } from "react";
import { useRouter } from "@/lib/nav";
import {
  ArrowLeft, CloudDownload, Eye, EyeOff, ExternalLink, FileCode2, KeyRound, Loader2, Lock, Pause, Play, Plus,
  RefreshCw, Rocket, RotateCw, Save, ScrollText, Send, Square, SquareTerminal, Trash2, Undo2,
} from "lucide-react";
import { toast } from "sonner";
import { stackConsole, stackDelete, stackEnvReveal, stackLogs, stackOp, stackSave } from "../actions";
import { Deployments } from "./deployments";
import { useAction } from "@/components/use-action";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input, Select } from "@/components/ui/input";
import { StatusDot } from "@/components/status-dot";
import { cn } from "@/lib/utils";
import { dockerStatus, shortImage } from "@/lib/docker";
import { messages, useT } from "@/lib/i18n";
import type { StackDetail } from "@/lib/types";

type Tab = "deploys" | "console" | "logs" | "compose" | "env";

export function StackView({ stack }: { stack: StackDetail }) {
  const t = useT();
  const router = useRouter();
  const { pending, run } = useAction();
  const [tab, setTab] = useState<Tab>(stack.app ? "deploys" : stack.console ? "console" : "logs");
  const running = stack.containers.filter((c) => c.state === "running").length;
  const healthy = stack.containers.length > 0 && running === stack.containers.length;
  const hubSelf = stack.name === "hub";
  const op = (action: Parameters<typeof stackOp>[1], service?: string) => run(() => stackOp(stack.name, action, service), () => router.refresh());

  return (
    <div className="grid gap-5 [&>*]:min-w-0">
      <div className="flex flex-wrap items-center gap-3">
        <Link href="/admin/stacks" className="grid size-8 place-items-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground">
          <ArrowLeft className="size-4" />
        </Link>
        <StatusDot up={healthy} pending={stack.containers.length === 0} />
        <h2 className="text-xl font-semibold tracking-tight">{stack.name}</h2>
        <span className="text-sm text-muted-foreground">{t.stacks.view.containers(running, stack.containers.length)}</span>
        {stack.readOnly && <Badge variant="outline"><Lock className="size-3" /> {t.stacks.view.critical}</Badge>}
        {stack.urls.map((u) => (
          <a key={u} href={u} target="_blank" rel="noreferrer" className="flex items-center gap-1 text-sm text-primary hover:underline">
            {u.replace(/^https?:\/\//, "")} <ExternalLink className="size-3" />
          </a>
        ))}
        <div className="ml-auto flex flex-wrap gap-1.5">
          {pending && <Loader2 className="size-5 animate-spin self-center text-muted-foreground" />}
          {!stack.readOnly && (
            <>
              <Button size="sm" variant="outline" disabled={pending} aria-label={t.stacks.start} title={t.stacks.start} onClick={() => op("up")}><Play /> <span className="hidden sm:inline">{t.stacks.start}</span></Button>
              <Button size="sm" variant="outline" disabled={pending} aria-label={t.stacks.stop} title={t.stacks.stop}
                onClick={() => confirm(t.stacks.view.confirmStopAll(stack.name)) && op("stop")}><Square /> <span className="hidden sm:inline">{t.stacks.stop}</span></Button>
            </>
          )}
          {!hubSelf && (
            <Button size="sm" variant="outline" disabled={pending} aria-label={t.stacks.restart} title={t.stacks.restart}
              onClick={() => confirm(t.stacks.view.confirmRestart(stack.name)) && op("restart")}><RotateCw /> <span className="hidden sm:inline">{t.stacks.restart}</span></Button>
          )}
          {!stack.readOnly && (
            <Button size="sm" variant="outline" disabled={pending} aria-label={t.stacks.view.update} title={t.stacks.view.updateTitle}
              onClick={() => confirm(t.stacks.view.confirmUpdate(stack.name)) && op("pull")}><CloudDownload /> <span className="hidden sm:inline">{t.stacks.view.update}</span></Button>
          )}
          <Button size="sm" variant="ghost" onClick={() => router.refresh()} aria-label={t.stacks.refresh}><RefreshCw /></Button>
          {!stack.readOnly && (
            <Button size="sm" variant="ghost" disabled={pending} className="text-muted-foreground hover:text-destructive"
              title={t.stacks.view.delete} aria-label={t.stacks.view.delete}
              onClick={() => {
                const typed = prompt(t.stacks.view.confirmDelete(stack.name, stack.app));
                if (typed?.trim() === stack.name) run(() => stackDelete(stack.name), (r) => r.ok && router.push("/admin/stacks"));
                else if (typed !== null) toast.error(t.stacks.view.nameMismatch);
              }}><Trash2 /></Button>
          )}
        </div>
      </div>

      <Card className="divide-y">
        {stack.containers.map((c) => (
          <div key={c.name} className="flex min-w-0 items-center gap-2 px-3 py-2 text-sm sm:gap-3 sm:px-4 sm:py-2.5">
            <StatusDot up={c.state === "running" && c.health !== "unhealthy"} />
            <span className="min-w-0 truncate font-medium md:max-w-[40%] md:shrink-0" title={c.name}>{c.name}</span>
            {c.service !== c.name && <span className="hidden shrink-0 text-xs text-muted-foreground sm:inline">{c.service}</span>}
            <span className="hidden min-w-0 flex-1 truncate font-mono text-xs text-muted-foreground md:block" title={c.image}>{shortImage(c.image)}</span>
            <span className="ml-auto shrink-0 text-xs whitespace-nowrap text-muted-foreground" title={c.status}>{dockerStatus(c.status)}</span>
            {!stack.readOnly && (
              <div className="flex shrink-0 gap-0.5">
                {c.state === "running" ? (
                  <Button size="icon" variant="ghost" disabled={pending} title={t.stacks.stop} aria-label={t.stacks.view.stopOne(c.service)}
                    onClick={() => confirm(t.stacks.view.confirmStopOne(c.name)) && op("stop", c.service)}><Square /></Button>
                ) : (
                  <Button size="icon" variant="ghost" disabled={pending} title={t.stacks.start} aria-label={t.stacks.view.startOne(c.service)}
                    onClick={() => op("start", c.service)}><Play /></Button>
                )}
                <Button size="icon" variant="ghost" disabled={pending} title={t.stacks.restart} aria-label={t.stacks.view.restartOne(c.service)}
                  onClick={() => op("restart", c.service)}><RotateCw /></Button>
              </div>
            )}
          </div>
        ))}
        {stack.containers.length === 0 && <p className="px-4 py-3 text-sm text-muted-foreground">{t.stacks.view.noContainers}</p>}
      </Card>

      <div className="flex gap-1 overflow-x-auto border-b [scrollbar-width:none]">
        {([
          ...(stack.app ? [["deploys", Rocket]] as const : []),
          ...(stack.console ? [["console", SquareTerminal]] as const : []),
          ["logs", ScrollText], ["compose", FileCode2], ["env", KeyRound],
        ] as const).map(([k, Icon]) => (
          <button key={k} type="button" onClick={() => setTab(k)}
            className={cn("relative flex shrink-0 cursor-pointer items-center gap-2 px-3 py-2 text-sm whitespace-nowrap [&_svg]:size-4",
              tab === k ? "text-foreground" : "text-muted-foreground hover:text-foreground")}>
            <Icon /> {t.stacks.tabs[k]}
            {tab === k && <span className="absolute inset-x-2 -bottom-px h-0.5 rounded-full bg-primary" />}
          </button>
        ))}
      </div>
      {tab === "deploys" && stack.app && <Deployments name={stack.name} />}
      {tab === "console" && stack.console && <Console stack={stack} />}
      {tab === "logs" && <Logs stack={stack} />}
      {tab === "compose" && <ComposeEditor stack={stack} />}
      {tab === "env" && <EnvEditor stack={stack} />}
    </div>
  );
}

// --- Logs en direct (suivi toutes les 2 s) ------------------------------------------------------------

const MAX_LINES = 5000;
// Conteneurs en mode terminal (tty, ex. Minecraft) : codes couleur ANSI et lignes d'invite « >.... » à retirer
// eslint-disable-next-line no-control-regex
const ANSI = /\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|[\x00-\x08\x0b-\x1f]/g;

function cleanLines(text: string) {
  return text
    .split("\n")
    .map((l) => l.replace(ANSI, ""))
    .filter((l) => {
      const msg = l.replace(/^\S+\s+\|\s(\d{4}-\d\d-\d\dT[\d:.]+Z)?\s?/, "");
      return msg.trim() !== "" && !/^>\s*\.*\s*$/.test(msg.trim());
    });
}

function Logs({ stack, fixedService, footer }: { stack: StackDetail; fixedService?: string; footer?: React.ReactNode }) {
  const t = useT();
  const services = useMemo(() => [...new Set(stack.containers.map((c) => c.service))].sort(), [stack.containers]);
  const [chosen, setService] = useState<string>("");
  const service = fixedService ?? chosen;
  const [lines, setLines] = useState<string[]>([]);
  const [live, setLive] = useState(true);
  const [filter, setFilter] = useState("");
  const [error, setError] = useState<string | null>(null);
  const since = useRef<string | null>(null);
  const box = useRef<HTMLPreElement>(null);
  const stick = useRef(true);
  const liveRef = useRef(live);
  useEffect(() => { liveRef.current = live; }, [live]);

  useEffect(() => {
    let stop = false;
    since.current = null;
    setLines([]);
    const tick = async () => {
      const r = await stackLogs(stack.name, service || null, since.current);
      if (stop) return;
      if ("error" in r && r.error) setError(r.error);
      else setError(null);
      if (r.text) setLines((prev) => [...prev, ...cleanLines(r.text)].slice(-MAX_LINES));
      since.current = r.now || since.current;
    };
    tick();
    const id = setInterval(() => liveRef.current && tick(), 2000);
    return () => { stop = true; clearInterval(id); };
  }, [stack.name, service]);

  useEffect(() => {
    if (stick.current && box.current) box.current.scrollTop = box.current.scrollHeight;
  }, [lines]);

  const shown = filter ? lines.filter((l) => l.toLowerCase().includes(filter.toLowerCase())) : lines;
  return (
    <Card className="overflow-hidden">
      <div className="flex flex-wrap items-center gap-2 border-b px-3 py-2">
        {!fixedService && (
          <Select value={service} onChange={(e) => setService(e.target.value)} className="h-8 w-44 text-xs">
            <option value="">{t.stacks.logs.allServices}</option>
            {services.map((s) => <option key={s} value={s}>{s}</option>)}
          </Select>
        )}
        <Input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder={t.stacks.logs.filter} className="h-8 w-48 text-xs" />
        <Button size="sm" variant={live ? "secondary" : "outline"} onClick={() => setLive((v) => !v)}>
          {live ? <><Pause /> {t.stacks.logs.live}</> : <><Play /> {t.stacks.logs.paused}</>}
        </Button>
        <span className="ml-auto text-xs text-muted-foreground">{t.stacks.logs.lines(shown.length)}</span>
        <Button size="sm" variant="ghost" onClick={() => setLines([])} title={t.stacks.logs.clear}><Trash2 /></Button>
      </div>
      {error && <p className="px-3 py-2 text-xs text-destructive">{error}</p>}
      <pre
        ref={box}
        onScroll={(e) => {
          const el = e.currentTarget;
          stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
        }}
        className="h-[60vh] overflow-auto bg-[#0b0b10] p-3 font-mono text-[12px] leading-5 text-zinc-200"
      >
        {shown.map((l, i) => <LogLine key={i} line={l} multi={!service && services.length > 1} />)}
      </pre>
      {footer}
    </Card>
  );
}

function LogLine({ line, multi }: { line: string; multi: boolean }) {
  // Format : "<conteneur>  | 2026-10-18T20:56:59.229143Z message"
  const m = line.match(/^(\S+)\s+\|\s(\d{4}-\d\d-\d\dT[\d:.]+Z)\s?(.*)$/);
  if (!m) return <div className="whitespace-pre-wrap break-all">{line}</div>;
  const level = /\b(error|err|fatal|panic|exception)\b/i.test(m[3]) ? "text-red-400" : /\bwarn(ing)?\b/i.test(m[3]) ? "text-amber-300" : "";
  return (
    <div className="whitespace-pre-wrap break-all">
      <span className="text-zinc-500">{m[2].slice(5, 19).replace("T", " ")} </span>
      {multi && <span className="text-indigo-300">{m[1]} </span>}
      <span className={level}>{m[3]}</span>
    </div>
  );
}

// --- Console (logs du service + commandes) ------------------------------------------------------------

function Console({ stack }: { stack: StackDetail }) {
  const t = useT();
  const console_ = stack.console!;
  const [line, setLine] = useState("");
  const [busy, setBusy] = useState(false);
  const [replies, setReplies] = useState<{ cmd: string; out: string; ok: boolean }[]>([]);
  const history = useRef<string[]>([]);
  const pos = useRef(-1);
  const send = async () => {
    const cmd = line.trim();
    if (!cmd || busy) return;
    setBusy(true);
    history.current = [cmd, ...history.current.filter((h) => h !== cmd)].slice(0, 50);
    pos.current = -1;
    setLine("");
    const r = await stackConsole(stack.name, cmd);
    setReplies((p) => [...p, { cmd, out: r.output, ok: r.ok }].slice(-30));
    setBusy(false);
  };
  return (
    <Logs
      stack={stack}
      fixedService={console_.service}
      footer={
        <div className="border-t bg-[#0b0b10]">
          {replies.length > 0 && (
            <div className="max-h-48 overflow-auto border-b border-white/5 px-3 py-2 font-mono text-[12px] leading-5">
              {replies.map((r, i) => (
                <div key={i}>
                  <span className="text-indigo-300">» {r.cmd}</span>
                  {r.out && <div className={cn("whitespace-pre-wrap", r.ok ? "text-zinc-300" : "text-red-400")}>{r.out}</div>}
                </div>
              ))}
            </div>
          )}
          <form className="flex items-center gap-2 px-3 py-2" onSubmit={(e) => { e.preventDefault(); send(); }}>
            <span className="font-mono text-sm text-indigo-300">›</span>
            <input
              value={line}
              onChange={(e) => setLine(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "ArrowUp" && history.current.length) {
                  e.preventDefault();
                  pos.current = Math.min(pos.current + 1, history.current.length - 1);
                  setLine(history.current[pos.current]);
                }
                if (e.key === "ArrowDown") {
                  e.preventDefault();
                  pos.current = Math.max(pos.current - 1, -1);
                  setLine(pos.current < 0 ? "" : history.current[pos.current]);
                }
              }}
              placeholder={t.stacks.console.placeholder(console_.command.join(" "))}
              className="flex-1 bg-transparent font-mono text-[13px] text-zinc-100 outline-none placeholder:text-zinc-600"
              autoFocus
            />
            <Button size="sm" disabled={busy || !line.trim()}>{busy ? <Loader2 className="animate-spin" /> : <Send />} {t.stacks.console.send}</Button>
          </form>
        </div>
      }
    />
  );
}

// --- compose.yaml --------------------------------------------------------------------------------------

function ComposeEditor({ stack }: { stack: StackDetail }) {
  const t = useT();
  const router = useRouter();
  const { pending, run } = useAction();
  const [text, setText] = useState(stack.compose);
  const dirty = text !== stack.compose;
  useEffect(() => setText(stack.compose), [stack.compose]);
  return (
    <Card className="overflow-hidden">
      <div className="flex flex-wrap items-center gap-2 border-b px-3 py-2 text-xs text-muted-foreground">
        {stack.readOnly ? (
          <span className="flex items-center gap-1"><Lock className="size-3" /> {t.stacks.compose.readOnly}</span>
        ) : (
          <span>{t.stacks.compose.help(<code key="check">docker compose config</code>, <code key="up">up -d</code>)}</span>
        )}
        {!stack.readOnly && (
          <div className="ml-auto flex gap-1.5">
            <Button size="sm" variant="ghost" disabled={!dirty || pending} onClick={() => setText(stack.compose)}><Undo2 /> {t.stacks.undo}</Button>
            <Button size="sm" disabled={!dirty || pending}
              onClick={() => run(() => stackSave(stack.name, text, null), (r) => r.ok && router.refresh())}>
              {pending ? <Loader2 className="animate-spin" /> : <Save />} {t.stacks.compose.save}
            </Button>
          </div>
        )}
      </div>
      <textarea
        value={text}
        readOnly={stack.readOnly}
        spellCheck={false}
        onChange={(e) => setText(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Tab") {
            e.preventDefault();
            const el = e.currentTarget;
            const { selectionStart: a, selectionEnd: b } = el;
            setText(text.slice(0, a) + "  " + text.slice(b));
            requestAnimationFrame(() => el.setSelectionRange(a + 2, a + 2));
          }
          if ((e.metaKey || e.ctrlKey) && e.key === "s" && dirty && !stack.readOnly) {
            e.preventDefault();
            run(() => stackSave(stack.name, text, null), (r) => r.ok && router.refresh());
          }
        }}
        className="h-[60vh] w-full resize-y bg-[#0b0b10] p-3 font-mono text-[12.5px] leading-5 text-zinc-100 outline-none"
      />
    </Card>
  );
}

// --- .env (valeurs masquées, révélées à la demande) -------------------------------------------------------

function EnvEditor({ stack }: { stack: StackDetail }) {
  const t = useT();
  const router = useRouter();
  const { pending, run } = useAction();
  const [changes, setChanges] = useState<Record<string, string | null>>({});
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [newKey, setNewKey] = useState("");
  const [newValue, setNewValue] = useState("");
  const dirty = Object.keys(changes).length > 0;
  const added = Object.entries(changes).filter(([k, v]) => v !== null && !stack.env.some((e) => e.key === k));

  if (stack.readOnly)
    return (
      <Card className="p-4 text-sm text-muted-foreground">
        <Lock className="mr-1 inline size-3.5" /> {t.stacks.env.critical(stack.env.length)}
      </Card>
    );
  return (
    <Card className="overflow-hidden">
      <div className="flex flex-col gap-2 border-b px-3 py-2 text-xs text-muted-foreground sm:flex-row sm:items-center">
        <p>{t.stacks.env.hint}</p>
        <div className="flex justify-end gap-1.5 sm:ml-auto sm:shrink-0">
          <Button size="sm" variant="ghost" disabled={!dirty || pending} onClick={() => setChanges({})}><Undo2 /> {t.stacks.undo}</Button>
          <Button size="sm" disabled={!dirty || pending}
            onClick={() => run(() => stackSave(stack.name, null, changes), (r) => { if (r.ok) { setChanges({}); setRevealed({}); router.refresh(); } })}>
            {pending ? <Loader2 className="animate-spin" /> : <Save />} {t.stacks.env.save}
          </Button>
        </div>
      </div>
      <div className="divide-y">
        {stack.env.map(({ key, length }) => {
          const deleted = changes[key] === null;
          const value = changes[key] ?? revealed[key];
          return (
            <div key={key} className={cn("flex flex-wrap items-center gap-x-2 gap-y-1.5 px-3 py-1.5 sm:flex-nowrap", deleted && "opacity-40 line-through")}>
              <code className="min-w-0 flex-1 truncate text-xs sm:w-64 sm:flex-none" title={key}>{key}</code>
              {value !== undefined && !deleted ? (
                <Input value={value ?? ""} onChange={(e) => setChanges((c) => ({ ...c, [key]: e.target.value }))}
                  className="order-last h-7 basis-full font-mono text-xs sm:order-none sm:min-w-0 sm:flex-1 sm:basis-auto" />
              ) : (
                <span className="hidden min-w-0 flex-1 truncate font-mono text-xs text-muted-foreground sm:block">{"•".repeat(Math.min(length, 24))}{length === 0 && t.stacks.env.empty}</span>
              )}
              {value === undefined && !deleted && (
                <Button size="icon" variant="ghost" aria-label={t.stacks.env.show(key)} title={t.stacks.env.showTitle}
                  onClick={async () => {
                    const v = await stackEnvReveal(stack.name, key);
                    if (v === null) toast.error(messages().stacks.env.readError);
                    else setRevealed((r) => ({ ...r, [key]: v }));
                  }}><Eye /></Button>
              )}
              {value !== undefined && !deleted && changes[key] === undefined && (
                <Button size="icon" variant="ghost" aria-label={t.stacks.env.hide(key)}
                  onClick={() => setRevealed(({ [key]: _, ...r }) => r)}><EyeOff /></Button>
              )}
              <Button size="icon" variant="ghost" aria-label={t.stacks.env.remove(key)} className="hover:text-destructive"
                onClick={() => setChanges((c) => deleted ? (({ [key]: _, ...r }) => r)(c) : { ...c, [key]: null })}>
                {deleted ? <Undo2 /> : <Trash2 />}
              </Button>
            </div>
          );
        })}
        {added.map(([k, v]) => (
          <div key={k} className="flex flex-wrap items-center gap-x-2 gap-y-1.5 bg-success/5 px-3 py-1.5 sm:flex-nowrap">
            <code className="min-w-0 flex-1 truncate text-xs sm:w-64 sm:flex-none" title={k}>{k}</code>
            <Input value={v ?? ""} onChange={(e) => setChanges((c) => ({ ...c, [k]: e.target.value }))}
              className="order-last h-7 basis-full font-mono text-xs sm:order-none sm:min-w-0 sm:flex-1 sm:basis-auto" />
            <Button size="icon" variant="ghost" aria-label={t.stacks.env.discard(k)} onClick={() => setChanges(({ [k]: _, ...r }) => r)}><Trash2 /></Button>
          </div>
        ))}
        <form
          className="grid gap-2 px-3 py-2 sm:flex sm:items-center"
          onSubmit={(e) => {
            e.preventDefault();
            const k = newKey.trim();
            if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(k)) return toast.error(t.stacks.env.invalidName);
            setChanges((c) => ({ ...c, [k]: newValue }));
            setNewKey("");
            setNewValue("");
          }}
        >
          <Input value={newKey} onChange={(e) => setNewKey(e.target.value)} placeholder={t.stacks.env.newKey} className="h-8 font-mono text-xs sm:h-7 sm:w-64 sm:shrink-0" />
          <Input value={newValue} onChange={(e) => setNewValue(e.target.value)} placeholder={t.stacks.env.newValue} className="h-8 min-w-0 font-mono text-xs sm:h-7" />
          <Button size="sm" variant="outline" className="sm:shrink-0"><Plus /> {t.stacks.env.add}</Button>
        </form>
      </div>
    </Card>
  );
}
