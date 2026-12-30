import { Link } from "@/lib/nav";
import { useEffect, useMemo, useState } from "react";
import { useRouter } from "@/lib/nav";
import { ArrowLeft, Boxes, FileCode2, GitBranch, Loader2, Lock, Rocket, Search } from "lucide-react";
import { appCreate, ghBranches, ghRepos, stackCreate, type NewStack } from "../actions";
import type { Repo } from "@/lib/types";
import { useAction } from "@/components/use-action";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label, Select } from "@/components/ui/input";
import { useT } from "@/lib/i18n";
import { site } from "@/lib/site";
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
  const t = useT();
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

  return (
    <div className="mx-auto grid max-w-2xl gap-5">
      <div className="flex items-center gap-3">
        <Link href="/admin/stacks" className="grid size-8 place-items-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground">
          <ArrowLeft className="size-4" />
        </Link>
        <h2 className="text-xl font-semibold tracking-tight">{t.stacks.newStack}</h2>
      </div>
      <div className="grid gap-2 sm:grid-cols-3">
        {([["github", GitBranch], ["image", Boxes], ["compose", FileCode2]] as const).map(([k, Icon]) => (
          <button key={k} type="button" onClick={() => setMode(k)}
            className={cn("cursor-pointer rounded-xl border p-4 text-left transition", mode === k ? "border-primary bg-primary/5" : "hover:bg-muted/50")}>
            <Icon className="mb-2 size-5 text-primary" />
            <div className="text-sm font-medium">{t.stacks.form.modes[k].title}</div>
            <div className="text-xs text-muted-foreground">{t.stacks.form.modes[k].hint}</div>
          </button>
        ))}
      </div>
      <Card>
        <CardHeader>
          <CardTitle>{t.stacks.form.heading[mode]}</CardTitle>
          <CardDescription>
            {t.stacks.form.createdIn(name || t.stacks.form.pathName)}
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-4">
          <div className="grid gap-1.5">
            <Label htmlFor="name">{t.stacks.form.name}</Label>
            <Input id="name" value={name} onChange={(e) => { setNameTouched(true); setName(e.target.value.toLowerCase().replace(/[^a-z0-9-]/g, "")); }} placeholder={t.stacks.form.nameExample} />
          </div>
          {mode === "github" ? (
            <>
              <div className="grid gap-1.5">
                <Label>{t.stacks.form.repo}</Label>
                {repo ? (
                  <div className="flex items-center gap-2 rounded-md border bg-background/60 px-3 py-2 text-sm">
                    <GitBranch className="size-4 text-primary" />
                    <span className="font-mono">{repo.repo}</span>
                    {repo.private && <Lock className="size-3 text-muted-foreground" />}
                    <button type="button" className="ml-auto cursor-pointer text-xs text-muted-foreground hover:text-foreground" onClick={() => setRepo(null)}>{t.stacks.form.change}</button>
                  </div>
                ) : (
                  <div className="rounded-md border">
                    <div className="relative border-b">
                      <Search className="pointer-events-none absolute top-2.5 left-2.5 size-4 text-muted-foreground" />
                      <input value={repoQuery} onChange={(e) => setRepoQuery(e.target.value)} placeholder={t.stacks.form.searchRepo} autoFocus
                        className="h-9 w-full bg-transparent pl-8 text-sm outline-none" />
                    </div>
                    <div className="max-h-64 overflow-auto p-1">
                      {repos === null && <p className="flex items-center gap-2 p-2 text-xs text-muted-foreground"><Loader2 className="size-3.5 animate-spin" /> {t.stacks.form.loadingRepos}</p>}
                      {repoMatches.map((r) => (
                        <button key={r.repo} type="button" onClick={() => pickRepo(r)}
                          className="flex w-full cursor-pointer items-center gap-2 rounded px-2 py-1.5 text-left text-sm hover:bg-muted">
                          <span className="truncate font-mono text-xs">{r.repo}</span>
                          {r.private && <Lock className="size-3 shrink-0 text-muted-foreground" />}
                          <span className="ml-auto shrink-0 text-[11px] text-muted-foreground">{r.pushedAt.slice(0, 10)}</span>
                        </button>
                      ))}
                      {repos !== null && repoMatches.length === 0 && <p className="p-2 text-xs text-muted-foreground">{t.stacks.form.noRepos}</p>}
                    </div>
                  </div>
                )}
              </div>
              {repo && (
                <>
                  <div className="grid grid-cols-2 gap-3">
                    <div className="grid gap-1.5">
                      <Label htmlFor="branch">{t.stacks.form.branch}</Label>
                      <Select id="branch" value={branch} onChange={(e) => setBranch(e.target.value)}>
                        {branches.map((b) => <option key={b} value={b}>{b}</option>)}
                      </Select>
                    </div>
                    <div className="grid gap-1.5">
                      <Label htmlFor="dockerfile">Dockerfile</Label>
                      <Input id="dockerfile" value={dockerfile} onChange={(e) => setDockerfile(e.target.value)} className="font-mono" />
                    </div>
                  </div>
                  <div className="grid grid-cols-[1fr_120px] gap-3">
                    <div className="grid gap-1.5">
                      <Label htmlFor="gdomain">{t.stacks.form.domain}</Label>
                      <Input id="gdomain" value={effectiveDomain} onChange={(e) => { setDomainTouched(true); setDomain(e.target.value); }} placeholder={suggested(t.stacks.form.nameExample)} />
                    </div>
                    <div className="grid gap-1.5">
                      <Label htmlFor="gport">{t.stacks.form.appPort}</Label>
                      <Input id="gport" value={port} onChange={(e) => setPort(e.target.value.replace(/\D/g, ""))} inputMode="numeric" />
                    </div>
                  </div>
                  <div className="grid gap-1.5">
                    <Label htmlFor="gvolume">{t.stacks.form.volume}</Label>
                    <Input id="gvolume" value={volume} onChange={(e) => setVolume(e.target.value)} placeholder="/app/data" className="font-mono" />
                  </div>
                </>
              )}
            </>
          ) : mode === "image" ? (
            <>
              <div className="grid gap-1.5">
                <Label htmlFor="image">{t.stacks.form.image}</Label>
                <Input id="image" value={image} onChange={(e) => setImage(e.target.value)} placeholder="louislam/uptime-kuma:2" className="font-mono" />
              </div>
              <div className="grid grid-cols-[1fr_120px] gap-3">
                <div className="grid gap-1.5">
                  <Label htmlFor="domain">{t.stacks.form.domain}</Label>
                  <Input id="domain" value={effectiveDomain} onChange={(e) => { setDomainTouched(true); setDomain(e.target.value); }} placeholder={suggested(t.stacks.form.nameExample)} />
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor="port">{t.stacks.form.internalPort}</Label>
                  <Input id="port" value={port} onChange={(e) => setPort(e.target.value.replace(/\D/g, ""))} inputMode="numeric" />
                </div>
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="volume">{t.stacks.form.volume}</Label>
                <Input id="volume" value={volume} onChange={(e) => setVolume(e.target.value)} placeholder="/app/data" className="font-mono" />
              </div>
            </>
          ) : (
            <>
              <textarea value={compose} onChange={(e) => setCompose(e.target.value)} spellCheck={false}
                className="h-80 w-full rounded-md border bg-[#0b0b10] p-3 font-mono text-[12.5px] leading-5 text-zinc-100 outline-none" />
              <div className="grid gap-1.5">
                <Label htmlFor="cdomain">{t.stacks.form.composeDomain}</Label>
                <Input id="cdomain" value={domain} onChange={(e) => { setDomainTouched(true); setDomain(e.target.value); }} placeholder={suggested(t.stacks.form.nameExample)} />
              </div>
            </>
          )}
          <div className="grid gap-1.5">
            <Label htmlFor="env">{t.stacks.form.env}</Label>
            <textarea id="env" value={env} onChange={(e) => setEnv(e.target.value)} spellCheck={false} placeholder={"TZ=Europe/Paris\nSECRET_KEY=..."}
              className="h-24 rounded-md border border-input bg-background/60 p-2 font-mono text-xs outline-none focus-visible:border-ring" />
          </div>
          {mode !== "compose" && effectiveDomain && (
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" checked={discord} onChange={(e) => setDiscord(e.target.checked)} className="mt-0.5 accent-[var(--primary)]" />
              <span>
                <span className="flex items-center gap-1.5"><Lock className="size-4 text-primary" /> {t.stacks.form.discord}</span>
                <span className="block text-xs text-muted-foreground">{t.stacks.form.discordHint}</span>
              </span>
            </label>
          )}
          <Button disabled={pending || !name || (mode === "image" && !image) || (mode === "github" && (!repo || !branch))} onClick={submit} className="mt-1">
            {pending ? <><Loader2 className="animate-spin" /> {t.stacks.form.creating}</> : <><Rocket /> {mode === "github" ? t.stacks.form.createDeploy : t.stacks.form.createStart}</>}
          </Button>
        </CardContent>
      </Card>
    </div>
  );
}
