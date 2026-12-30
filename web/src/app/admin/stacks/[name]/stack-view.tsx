import { useEffect, useMemo, useRef, useState } from "react";
import {
  CloudDownload, Eraser, ExternalLink, Eye, EyeOff, FileCode2, KeyRound, Lock, Pause, Play, Plus, Rocket, RotateCw, ScrollText, Send, Square,
  SquareTerminal, Trash2, Undo2,
} from "lucide-react";
import { toast } from "sonner";
import { stackConsole, stackDelete, stackEnvReveal, stackLogs, stackOp, stackSave } from "../actions";
import { isFine, RefreshButton } from "../stacks-panel";
import { Deployments } from "./deployments";
import { ask } from "@/components/ask";
import { PageHeader } from "@/components/page-header";
import { StatusDot } from "@/components/status-dot";
import { useAction } from "@/components/use-action";
import { Badge } from "@/components/ui/badge";
import { Button, IconButton } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { CodeEditor, codeClass } from "@/components/ui/code";
import { Input, SearchInput } from "@/components/ui/input";
import { MenuItem, MenuSeparator, MoreMenu } from "@/components/ui/menu";
import { Select } from "@/components/ui/select";
import { EmptyState, Notice } from "@/components/ui/states";
import { TabPanel, Tabs } from "@/components/ui/tabs";
import { dockerStatus, shortImage } from "@/lib/docker";
import { messages, useT } from "@/lib/i18n";
import { useRouter } from "@/lib/nav";
import type { StackDetail } from "@/lib/types";
import { cn } from "@/lib/utils";

type Tab = "deploys" | "console" | "logs" | "compose" | "env";

export function StackView({ stack }: { stack: StackDetail }) {
  const m = useT();
  const t = m.stacks;
  const router = useRouter();
  const { pending, run } = useAction();
  const [tab, setTab] = useState<Tab>(stack.app ? "deploys" : stack.console ? "console" : "logs");
  const total = stack.containers.length;
  const running = stack.containers.filter((c) => c.state === "running").length;
  const hubSelf = stack.name === "hub";
  const op = (action: Parameters<typeof stackOp>[1], service?: string) => run(() => stackOp(stack.name, action, service), () => router.refresh());
  const tabs = [
    ...(stack.app ? [{ value: "deploys", icon: Rocket }] as const : []),
    ...(stack.console ? [{ value: "console", icon: SquareTerminal }] as const : []),
    { value: "logs", icon: ScrollText }, { value: "compose", icon: FileCode2 }, { value: "env", icon: KeyRound },
  ] as const;

  return (
    <>
      <PageHeader
        back={{ href: "/admin/stacks", label: t.title }}
        title={<span className="flex flex-wrap items-center gap-x-3 gap-y-1">{stack.name}{stack.readOnly && <Badge variant="outline"><Lock /> {t.view.critical}</Badge>}</span>}
        description={
          <span className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span className="flex items-center gap-2"><StatusDot up={stack.containers.every(isFine)} pending={total === 0} /> {total === 0 ? t.panel.noContainers : t.panel.running(running, total)}</span>
            {stack.urls.map((u) => (
              <a key={u} href={u} target="_blank" rel="noreferrer" className="hit flex min-w-0 items-center gap-1 break-all text-link underline-offset-3 hover:underline">
                {u.replace(/^https?:\/\//, "")} <ExternalLink className="size-3.5 shrink-0" />
              </a>
            ))}
          </span>
        }
        actions={
          <>
            <RefreshButton />
            {!stack.readOnly && running < Math.max(total, 1) && <Button disabled={pending} onClick={() => op("up")}><Play /> {t.start}</Button>}
            {!hubSelf && running > 0 && (
              <Button variant="outline" disabled={pending}
                onClick={async () => { if (await ask.confirm({ title: t.restartTitle(stack.name), text: t.restartText, action: t.restart })) op("restart"); }}><RotateCw /> {t.restart}</Button>
            )}
            {!stack.readOnly && (
              <MoreMenu label={t.panel.actionsFor(stack.name)} loading={pending} className="size-9 border border-input bg-card">
                <MenuItem icon={CloudDownload} onSelect={async () => {
                  if (await ask.confirm({ title: t.updateTitle(stack.name), text: t.updateText, action: t.update })) op("pull");
                }}>{t.update}</MenuItem>
                {running > 0 && (
                  <MenuItem icon={Square} onSelect={async () => {
                    if (await ask.confirm({ title: t.stopTitle(stack.name), text: t.stopText, action: t.stop, danger: true })) op("stop");
                  }}>{t.stop}</MenuItem>
                )}
                <MenuSeparator />
                <MenuItem icon={Trash2} danger onSelect={async () => {
                  if (await ask.confirm({
                    title: t.view.deleteTitle(stack.name), text: t.view.deleteText(stack.app), action: t.view.delete, danger: true,
                    type: { value: stack.name, label: t.view.deleteType(stack.name) },
                  })) run(() => stackDelete(stack.name), (r) => r.ok && router.push("/admin/stacks"));
                }}>{t.view.delete}</MenuItem>
              </MoreMenu>
            )}
          </>
        }
      />

      <Card className="mb-6 divide-y">
        {stack.containers.map((c) => (
          <div key={c.name} className="flex min-h-12 min-w-0 items-center gap-3 px-4 py-2 sm:px-5">
            <StatusDot up={isFine(c)} />
            <div className="grid min-w-0 flex-1 md:grid-cols-[minmax(0,2fr)_minmax(0,3fr)_10rem] md:items-center md:gap-4">
              <span className="truncate font-medium" title={c.name}>{c.name}</span>
              <span className="truncate font-mono text-xs text-muted-foreground max-md:hidden" title={c.image}>{shortImage(c.image)}</span>
              <span className={cn("truncate text-xs md:hidden", isFine(c) ? "text-muted-foreground" : "text-destructive-text")}>{dockerStatus(c.status)}</span>
              <span className={cn("truncate text-right max-md:hidden", isFine(c) ? "text-muted-foreground" : "text-destructive-text")} title={c.status}>{dockerStatus(c.status)}</span>
            </div>
            {!stack.readOnly && (
              <MoreMenu label={t.panel.actionsFor(c.name)} disabled={pending}>
                {c.state === "running" && <MenuItem icon={RotateCw} onSelect={() => op("restart", c.service)}>{t.restart}</MenuItem>}
                {c.state === "running" ? (
                  <MenuItem icon={Square} onSelect={async () => {
                    if (await ask.confirm({ title: t.stopTitle(c.name), action: t.stop, danger: true })) op("stop", c.service);
                  }}>{t.stop}</MenuItem>
                ) : <MenuItem icon={Play} onSelect={() => op("start", c.service)}>{t.start}</MenuItem>}
              </MoreMenu>
            )}
          </div>
        ))}
        {total === 0 && <EmptyState title={t.view.noContainers} hint={!stack.readOnly && t.view.noContainersHint} className="py-8" />}
      </Card>

      <Tabs id="stack" label={stack.name} value={tab} onChange={setTab} className="mb-4" items={tabs.map((x) => ({ ...x, label: t.tabs[x.value] }))} />
      {tab === "deploys" && stack.app && <TabPanel id="stack" value="deploys"><Deployments name={stack.name} /></TabPanel>}
      {tab === "console" && stack.console && <TabPanel id="stack" value="console"><Console stack={stack} /></TabPanel>}
      {tab === "logs" && <TabPanel id="stack" value="logs"><Logs stack={stack} /></TabPanel>}
      <TabPanel id="stack" value="compose" hidden={tab !== "compose"}><ComposeEditor stack={stack} /></TabPanel>
      <TabPanel id="stack" value="env" hidden={tab !== "env"}><EnvEditor stack={stack} /></TabPanel>
    </>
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
  const t = useT().stacks.logs;
  const services = useMemo(() => [...new Set(stack.containers.map((c) => c.service))].sort(), [stack.containers]);
  const [chosen, setService] = useState<string>("");
  const service = fixedService ?? chosen;
  const [lines, setLines] = useState<string[]>([]);
  const [loaded, setLoaded] = useState(false);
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
    setLoaded(false);
    const tick = async () => {
      const r = await stackLogs(stack.name, service || null, since.current).catch((e: Error) => ({ text: "", now: "", error: e.message }));
      if (stop) return;
      setLoaded(true);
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
      <div className="flex flex-wrap items-center gap-2 border-b px-4 py-2.5">
        {!fixedService && services.length > 1 && (
          <Select value={service} onChange={setService} aria-label={t.service} className="w-full sm:w-48" options={[{ value: "", label: t.allServices }, ...services.map((s) => ({ value: s, label: s }))]} />
        )}
        <SearchInput value={filter} onChange={setFilter} placeholder={t.filter} className="min-w-0 flex-1 sm:max-w-60" />
        <span className="ml-auto text-muted-foreground tabular-nums max-sm:hidden" aria-live="off">{t.lines(shown.length)}</span>
        <Button variant="outline" onClick={() => setLive((v) => !v)}>{live ? <><Pause /> {t.pause}</> : <><Play /> {t.resume}</>}</Button>
        <IconButton label={t.clear} onClick={() => setLines([])} className="size-9"><Eraser /></IconButton>
      </div>
      {error && <Notice tone="danger" className="rounded-none border-x-0 border-t-0">{error}</Notice>}
      <pre
        ref={box} tabIndex={0} aria-label={t.title}
        onScroll={(e) => {
          const el = e.currentTarget;
          stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
        }}
        className={cn(codeClass, "h-[60vh] overflow-auto px-4 py-3 -outline-offset-2")}
      >
        {shown.map((l, i) => <LogLine key={i} line={l} multi={!service && services.length > 1} />)}
        {shown.length === 0 && <span className="font-sans text-sm text-muted-foreground">{!loaded ? t.loading : filter ? t.noMatch : t.empty}</span>}
      </pre>
      {footer}
    </Card>
  );
}

function LogLine({ line, multi }: { line: string; multi: boolean }) {
  // Format : "<conteneur>  | 2026-10-18T20:56:59.229143Z message"
  const m = line.match(/^(\S+)\s+\|\s(\d{4}-\d\d-\d\dT[\d:.]+Z)\s?(.*)$/);
  if (!m) return <div className="break-all whitespace-pre-wrap">{line}</div>;
  const level = /\b(error|err|fatal|panic|exception)\b/i.test(m[3]) ? "text-destructive-text" : /\bwarn(ing)?\b/i.test(m[3]) ? "text-warning-text" : "";
  return (
    <div className="break-all whitespace-pre-wrap">
      <span className="text-muted-foreground">{m[2].slice(5, 19).replace("T", " ")} </span>
      {multi && <span className="text-code-key">{m[1]} </span>}
      <span className={level}>{m[3]}</span>
    </div>
  );
}

// --- Console (logs du service + commandes) ------------------------------------------------------------

function Console({ stack }: { stack: StackDetail }) {
  const t = useT().stacks.console;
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
    const r = await stackConsole(stack.name, cmd).catch((e: Error) => ({ ok: false, output: e.message }));
    setReplies((p) => [...p, { cmd, out: r.output, ok: r.ok }].slice(-30));
    setBusy(false);
  };
  return (
    <Logs
      stack={stack}
      fixedService={console_.service}
      footer={
        <div className={cn(codeClass, "border-t")}>
          {replies.length > 0 && (
            <div aria-live="polite" className="max-h-48 overflow-auto border-b px-4 py-3">
              {replies.map((r, i) => (
                <div key={i}>
                  <span className="text-code-key">› {r.cmd}</span>
                  {r.out && <div className={cn("whitespace-pre-wrap", !r.ok && "text-destructive-text")}>{r.out}</div>}
                </div>
              ))}
            </div>
          )}
          <form className="flex items-center gap-2 px-4 py-2.5" onSubmit={(e) => { e.preventDefault(); send(); }}>
            <Input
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
              aria-label={t.label(console_.command.join(" "))} placeholder={t.placeholder}
              autoComplete="off" autoCapitalize="none" spellCheck={false} className="flex-1 font-mono" autoFocus
            />
            <Button loading={busy} disabled={!line.trim()}><Send /> {t.send}</Button>
          </form>
        </div>
      }
    />
  );
}

/** Bar above an editor: what it does, then undo and save, active once something changed */
function SaveBar({ children, dirty, pending, onUndo, onSave, label }: { children: React.ReactNode; dirty: boolean; pending: boolean; onUndo: () => void; onSave: () => void; label: string }) {
  const t = useT().stacks;
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2.5 border-b px-4 py-2.5">
      <p className="min-w-0 flex-1 basis-72 text-pretty text-muted-foreground">{children}</p>
      <div className="flex gap-2">
        {dirty && <Button variant="ghost" disabled={pending} onClick={onUndo}><Undo2 /> {t.undo}</Button>}
        <Button disabled={!dirty} loading={pending} onClick={onSave}>{label}</Button>
      </div>
    </div>
  );
}

// --- compose.yaml --------------------------------------------------------------------------------------

function ComposeEditor({ stack }: { stack: StackDetail }) {
  const t = useT().stacks.compose;
  const router = useRouter();
  const { pending, run } = useAction();
  const [text, setText] = useState(stack.compose);
  const dirty = text !== stack.compose;
  useEffect(() => setText(stack.compose), [stack.compose]);
  const save = () => run(() => stackSave(stack.name, text, null), (r) => r.ok && router.refresh());
  return (
    <Card className="overflow-hidden">
      {stack.readOnly
        ? <p className="flex items-center gap-2 border-b px-4 py-3 text-muted-foreground"><Lock className="size-4 shrink-0" /> {t.readOnly}</p>
        : <SaveBar dirty={dirty} pending={pending} onUndo={() => setText(stack.compose)} onSave={save} label={t.save}>{t.help}</SaveBar>}
      <CodeEditor value={text} onChange={setText} readOnly={stack.readOnly} onSave={() => dirty && !pending && !stack.readOnly && save()} label="compose.yaml" className="h-[60vh]" />
    </Card>
  );
}

// --- .env (valeurs masquées, révélées à la demande) -------------------------------------------------------

function EnvEditor({ stack }: { stack: StackDetail }) {
  const t = useT().stacks.env;
  const router = useRouter();
  const { pending, run } = useAction();
  const [changes, setChanges] = useState<Record<string, string | null>>({});
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [newKey, setNewKey] = useState("");
  const [newValue, setNewValue] = useState("");
  const added = Object.entries(changes).filter(([k, v]) => v !== null && !stack.env.some((e) => e.key === k));

  if (stack.readOnly) return <Card><EmptyState icon={Lock} title={t.critical} hint={t.criticalHint(stack.env.length)} /></Card>;
  const row = "flex flex-wrap items-center gap-x-3 gap-y-1.5 px-4 py-1.5 sm:flex-nowrap sm:px-5";
  const keyCls = "min-w-0 flex-1 truncate font-mono text-xs sm:w-64 sm:flex-none";
  const field = "order-last basis-full font-mono text-xs sm:order-none sm:min-w-0 sm:flex-1 sm:basis-auto";
  return (
    <Card className="overflow-hidden">
      <SaveBar
        dirty={Object.keys(changes).length > 0} pending={pending} onUndo={() => setChanges({})} label={t.save}
        onSave={() => run(() => stackSave(stack.name, null, changes), (r) => { if (r.ok) { setChanges({}); setRevealed({}); router.refresh(); } })}
      >
        {t.hint}
      </SaveBar>
      <div className="divide-y">
        {stack.env.map(({ key, length }) => {
          const deleted = changes[key] === null;
          const value = changes[key] ?? revealed[key];
          return (
            <div key={key} className={cn(row, "min-h-12")}>
              <span className={cn(keyCls, deleted && "text-muted-foreground line-through")} title={key}>{key}</span>
              {value !== undefined && !deleted ? (
                <Input aria-label={key} value={value ?? ""} onChange={(e) => setChanges((c) => ({ ...c, [key]: e.target.value }))} className={field} autoComplete="off" spellCheck={false} />
              ) : (
                <span className="min-w-0 flex-1 truncate text-muted-foreground max-sm:hidden">
                  {deleted ? t.willDelete : length === 0 ? t.empty : <span aria-label={t.hidden} className="tracking-wider">{"•".repeat(Math.min(length, 24))}</span>}
                </span>
              )}
              <span className="flex shrink-0">
                {value === undefined && !deleted && (
                  <IconButton label={t.show(key)} hint={t.showHint} onClick={async () => {
                    const v = await stackEnvReveal(stack.name, key).catch(() => null);
                    if (v === null) toast.error(messages().stacks.env.readError);
                    else setRevealed((r) => ({ ...r, [key]: v }));
                  }}><Eye /></IconButton>
                )}
                {value !== undefined && !deleted && changes[key] === undefined && (
                  <IconButton label={t.hide(key)} onClick={() => setRevealed(({ [key]: _, ...r }) => r)}><EyeOff /></IconButton>
                )}
                <IconButton label={deleted ? t.keep(key) : t.remove(key)}
                  onClick={() => setChanges((c) => deleted ? (({ [key]: _, ...r }) => r)(c) : { ...c, [key]: null })}>
                  {deleted ? <Undo2 /> : <Trash2 />}
                </IconButton>
              </span>
            </div>
          );
        })}
        {added.map(([k, v]) => (
          <div key={k} className={cn(row, "min-h-12")}>
            <span className="flex min-w-0 flex-1 items-center gap-2 sm:w-64 sm:flex-none"><span className="truncate font-mono text-xs" title={k}>{k}</span><Badge variant="accent">{t.added}</Badge></span>
            <Input aria-label={k} value={v ?? ""} onChange={(e) => setChanges((c) => ({ ...c, [k]: e.target.value }))} className={field} autoComplete="off" spellCheck={false} />
            <IconButton label={t.remove(k)} onClick={() => setChanges(({ [k]: _, ...r }) => r)}><Trash2 /></IconButton>
          </div>
        ))}
        <form
          className="grid gap-2 bg-muted/40 px-4 py-3 sm:flex sm:items-center sm:px-5"
          onSubmit={(e) => {
            e.preventDefault();
            const k = newKey.trim();
            if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(k)) return toast.error(t.invalidName);
            setChanges((c) => ({ ...c, [k]: newValue }));
            setNewKey("");
            setNewValue("");
          }}
        >
          <Input value={newKey} onChange={(e) => setNewKey(e.target.value)} aria-label={t.newKey} placeholder={t.newKey} className="font-mono text-xs sm:w-64 sm:shrink-0" autoComplete="off" autoCapitalize="none" spellCheck={false} />
          <Input value={newValue} onChange={(e) => setNewValue(e.target.value)} aria-label={t.newValue} placeholder={t.newValue} className="font-mono text-xs" autoComplete="off" autoCapitalize="none" spellCheck={false} />
          <Button variant="outline" disabled={!newKey.trim()}><Plus /> {t.add}</Button>
        </form>
      </div>
    </Card>
  );
}
