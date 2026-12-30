import { useEffect, useMemo, useState } from "react";
import { Boxes, FileCode2, GitBranch, Lock } from "lucide-react";
import { appCreate, ghBranches, ghRepos, stackCreate, type NewStack } from "../actions";
import { PageHeader } from "@/components/page-header";
import { useAction } from "@/components/use-action";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { CodeEditor } from "@/components/ui/code";
import { Checkbox, Field, Input, Label, SearchInput, Textarea } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/states";
import { dateTime, useT } from "@/lib/i18n";
import { Link, useRouter } from "@/lib/nav";
import { site } from "@/lib/site";
import type { Repo } from "@/lib/types";
import { cn } from "@/lib/utils";

/** Domain suggested for a stack; nothing when the hub has no domain (reached by IP address) */
const suggested = (name: string) => (name && site.baseDomain ? `${name}.${site.baseDomain}` : "");

const COMPOSE_EXAMPLE = `services:
  app:
    image: nginx:1-alpine
    container_name: myapp
    restart: unless-stopped
    networks:
      - proxy
    labels:
      - traefik.enable=true
      - traefik.http.routers.myapp.rule=Host(\`${suggested("myapp") || "myapp.example.com"}\`)
      - traefik.http.services.myapp.loadbalancer.server.port=80

networks:
  proxy:
    external: true
`;

function parseEnv(text: string) {
  const env: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$/);
    if (m) env[m[1]] = m[2];
  }
  return env;
}

export function NewStackForm() {
  const m = useT();
  const t = m.stacks.form;
  const router = useRouter();
  const { pending, run } = useAction();
  const [mode, setMode] = useState<NewStack["mode"] | "github">("github");
  const [repos, setRepos] = useState<Repo[] | null>(null);
  const [repoQuery, setRepoQuery] = useState("");
  const [repo, setRepo] = useState<Repo | null>(null);
  const [branches, setBranches] = useState<string[]>([]);
  const [branch, setBranch] = useState("");
  const [dockerfile, setDockerfile] = useState("Dockerfile");
  const [nameTouched, setNameTouched] = useState(false);
  useEffect(() => {
    if (mode === "github" && repos === null) ghRepos().then(setRepos).catch(() => setRepos([]));
  }, [mode, repos]);
  const repoMatches = useMemo(() => {
    const q = repoQuery.toLowerCase();
    return (repos ?? []).filter((r) => !q || r.repo.toLowerCase().includes(q)).slice(0, 8);
  }, [repos, repoQuery]);
  const pickRepo = (r: Repo) => {
    setRepo(r);
    setBranch(r.branch);
    setBranches([r.branch]);
    ghBranches(r.repo).then((b) => b.length && setBranches(b));
    if (!nameTouched) setName(r.repo.split("/")[1].toLowerCase().replace(/[^a-z0-9-]/g, "-").replace(/^-+|-+$/g, "").slice(0, 40));
    if (port === "80") setPort("3000");
  };
  const [name, setName] = useState("");
  const [image, setImage] = useState("");
  const [port, setPort] = useState("80");
  const [domain, setDomain] = useState("");
  const [domainTouched, setDomainTouched] = useState(false);
  const [volume, setVolume] = useState("");
  const [compose, setCompose] = useState(COMPOSE_EXAMPLE);
  const [env, setEnv] = useState("");
  const [discord, setDiscord] = useState(true);
  const effectiveDomain = domainTouched ? domain : suggested(name);

  const submit = () =>
    mode === "github" ? run(
      () => appCreate({
        name: name.trim(), repo: repo!.repo, branch, port: Number(port) || undefined, domain: effectiveDomain.trim(),
        volume, dockerfile, env: parseEnv(env), discord,
      }),
      (r) => r.ok && router.push(`/admin/stacks/${name.trim()}`),
    ) : run(
      () => stackCreate({
        name: name.trim(), mode, image, port: Number(port) || undefined, domain: effectiveDomain.trim(),
        volume, compose, env: parseEnv(env), discord,
      }),
      (r) => r.ok && router.push(`/admin/stacks/${name.trim()}`),
    );

  const domainField = (className?: string) => (
    <Field label={t.domain} optional hint={mode === "compose" ? t.composeDomainHint : t.domainHint} className={className}>
      {(id, help) => (
        <Input id={id} aria-describedby={help} value={mode === "compose" ? domain : effectiveDomain} placeholder={suggested(t.nameExample)} inputMode="url" autoCapitalize="none" spellCheck={false}
          onChange={(e) => { setDomainTouched(true); setDomain(e.target.value); }} />
      )}
    </Field>
  );
  const MODES = [["github", GitBranch], ["image", Boxes], ["compose", FileCode2]] as const;

  return (
    <div className="max-w-3xl">
      <PageHeader back={{ href: "/admin/stacks", label: m.stacks.title }} title={m.stacks.newStack} description={t.description} />
      <fieldset className="mb-4 grid gap-3 sm:grid-cols-3">
        <legend className="sr-only">{t.source}</legend>
        {MODES.map(([k, Icon]) => (
          <label key={k} className={cn("flex gap-3 rounded-xl border bg-card p-4 transition-colors has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-ring sm:flex-col sm:gap-2.5",
            mode === k ? "border-primary ring-1 ring-primary" : "hover:border-input hover:bg-muted/40")}>
            <input type="radio" name="mode" value={k} checked={mode === k} onChange={() => setMode(k)} className="sr-only" />
            <Icon className={cn("size-5 shrink-0", mode === k ? "text-link" : "text-muted-foreground")} />
            <span><span className="block font-medium">{t.modes[k].title}</span><span className="mt-0.5 block text-xs text-pretty text-muted-foreground">{t.modes[k].hint}</span></span>
          </label>
        ))}
      </fieldset>
      <Card>
        <form onSubmit={(e) => { e.preventDefault(); submit(); }}>
          <div className="grid gap-5 p-4 sm:p-5">
            {mode === "github" && (
              <div className="grid gap-1.5">
                <Label htmlFor="repo-search">{t.repo}</Label>
                {repo ? (
                  <div className="flex h-10 items-center gap-2.5 rounded-md border border-input pr-1 pl-3">
                    <GitBranch className="size-4 shrink-0 text-muted-foreground" />
                    <span className="min-w-0 truncate font-medium">{repo.repo}</span>
                    {repo.private && <Lock className="size-3.5 shrink-0 text-muted-foreground" aria-label={t.private} />}
                    <Button type="button" variant="ghost" size="sm" className="ml-auto" onClick={() => setRepo(null)}>{t.change}</Button>
                  </div>
                ) : (
                  <div className="overflow-hidden rounded-md border border-input">
                    <div className="border-b p-1.5"><SearchInput value={repoQuery} onChange={setRepoQuery} placeholder={t.searchRepo} /></div>
                    <div className="h-52 overflow-auto p-1">
                      {repos === null && <div role="status" aria-label={t.loadingRepos} className="grid gap-4 p-2.5">{[60, 45, 70, 50].map((n) => <span key={n} style={{ width: `${n}%` }}><Skeleton className="h-4" /></span>)}</div>}
                      {repoMatches.map((r) => (
                        <button key={r.repo} type="button" onClick={() => pickRepo(r)} className="flex min-h-9 w-full items-center gap-2 rounded-sm px-2.5 text-left outline-offset-[-2px] hover:bg-muted pointer-coarse:min-h-10">
                          <span className="truncate">{r.repo}</span>
                          {r.private && <Lock className="size-3.5 shrink-0 text-muted-foreground" aria-label={t.private} />}
                          <span className="ml-auto shrink-0 text-xs text-muted-foreground">{dateTime(r.pushedAt, { dateStyle: "medium" })}</span>
                        </button>
                      ))}
                      {repos !== null && repoMatches.length === 0 && <p className="p-2.5 text-muted-foreground">{repos.length === 0 ? t.noRepos : t.noMatch}</p>}
                    </div>
                  </div>
                )}
                <p className="text-xs text-muted-foreground">{t.repoHint}</p>
              </div>
            )}
            {mode === "image" && (
              <Field label={t.image}>
                {(id) => <Input id={id} value={image} onChange={(e) => setImage(e.target.value)} placeholder="louislam/uptime-kuma:2" autoCapitalize="none" spellCheck={false} />}
              </Field>
            )}
            {(mode !== "github" || repo) && (
              <>
                <Field label={t.name} hint={t.nameHint}>
                  {(id, help) => (
                    <Input id={id} aria-describedby={help} value={name} placeholder={t.nameExample} autoCapitalize="none" spellCheck={false} className="sm:max-w-xs"
                      onChange={(e) => { setNameTouched(true); setName(e.target.value.toLowerCase().replace(/[^a-z0-9-]/g, "")); }} />
                  )}
                </Field>
                {mode === "github" && (
                  <div className="grid gap-5 sm:grid-cols-2">
                    <Field label={t.branch} hint={t.branchHint}>{(id) => <Select id={id} value={branch} onChange={setBranch} options={branches.map((b) => ({ value: b, label: b }))} />}</Field>
                    <Field label="Dockerfile">{(id) => <Input id={id} value={dockerfile} onChange={(e) => setDockerfile(e.target.value)} autoCapitalize="none" spellCheck={false} />}</Field>
                  </div>
                )}
                {mode === "compose" ? (
                  <>
                    <div className="grid gap-1.5">
                      <Label htmlFor="compose">compose.yaml</Label>
                      <div className="overflow-hidden rounded-md border border-input"><CodeEditor id="compose" value={compose} onChange={setCompose} className="h-80" /></div>
                    </div>
                    {domainField()}
                  </>
                ) : (
                  <>
                    <div className="grid gap-5 sm:grid-cols-[minmax(0,1fr)_8rem]">
                      {domainField()}
                      <Field label={t.port}>{(id) => <Input id={id} value={port} onChange={(e) => setPort(e.target.value.replace(/\D/g, ""))} inputMode="numeric" />}</Field>
                    </div>
                    <Field label={t.volume} optional hint={t.volumeHint}>
                      {(id, help) => <Input id={id} aria-describedby={help} value={volume} onChange={(e) => setVolume(e.target.value)} placeholder="/app/data" autoCapitalize="none" spellCheck={false} />}
                    </Field>
                  </>
                )}
                <Field label={t.env} optional hint={t.envHint}>
                  {(id, help) => <Textarea id={id} aria-describedby={help} value={env} onChange={(e) => setEnv(e.target.value)} spellCheck={false} autoCapitalize="none" placeholder={"TZ=Europe/Paris\nSECRET_KEY=…"} className="min-h-24 font-mono text-xs" />}
                </Field>
                {mode !== "compose" && effectiveDomain && (
                  <label className="flex items-start gap-2.5">
                    <Checkbox checked={discord} onChange={(e) => setDiscord(e.target.checked)} className="mt-0.5" />
                    <span><span className="font-medium">{t.discord}</span><span className="block text-xs text-muted-foreground">{t.discordHint}</span></span>
                  </label>
                )}
              </>
            )}
          </div>
          <div className="flex justify-end gap-2 rounded-b-xl border-t bg-muted/40 px-4 py-3 sm:px-5">
            <Link href="/admin/stacks" className={buttonVariants({ variant: "outline" })}>{m.common.cancel}</Link>
            <Button loading={pending} disabled={!name || (mode === "image" && !image) || (mode === "github" && (!repo || !branch))}>
              {pending ? t.creating : mode === "github" ? t.createDeploy : t.createStart}
            </Button>
          </div>
        </form>
      </Card>
    </div>
  );
}
