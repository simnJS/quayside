import { useCallback, useEffect, useRef, useState } from "react";
import {
  ChevronRight, CircleCheck, CircleX, CloudUpload, Copy, Download, ExternalLink, FileAudio, FileIcon, Folder, FolderInput, FolderPlus, House, ImagePlay,
  KeyRound, Link2, Loader2, Pencil, Plus, RotateCcw, RotateCw, Trash2, Upload, Video, X,
} from "lucide-react";
import { toast } from "sonner";
import {
  cdnDelete, cdnFileMove, cdnFileRename, cdnFolderCreate, cdnFolderDelete, cdnFolderMove, cdnFolderRename, cdnPurge, cdnRestore,
  cdnTokenCreate, cdnTokenRevoke,
} from "./actions";
import { ask } from "@/components/ask";
import { CopyButton } from "@/components/copy-button";
import { PageHeader } from "@/components/page-header";
import { useAction } from "@/components/use-action";
import { Badge } from "@/components/ui/badge";
import { Button, IconButton } from "@/components/ui/button";
import { Card, Section } from "@/components/ui/card";
import { codeClass } from "@/components/ui/code";
import { Dialog } from "@/components/ui/dialog";
import { Field, Input, SearchInput } from "@/components/ui/input";
import { MenuItem, MenuSeparator, MoreMenu } from "@/components/ui/menu";
import { Select } from "@/components/ui/select";
import { EmptyState, Progress } from "@/components/ui/states";
import { Segmented } from "@/components/ui/tabs";
import { bytes, locale, messages, pct, timeAgo, useT } from "@/lib/i18n";
import { Link, usePage, useRouter } from "@/lib/nav";
import { cn } from "@/lib/utils";

type FileRow = {
  id: string; name: string; ext: string; mime: string; size: number; created: number; expires: number | null; views: number;
  owner: string; url: string; share: string; width: number | null; height: number | null; folder: string | null;
  /** Vignette des fichiers texte : premières lignes et format, ou petit SVG en data: */
  preview?: { text?: string; label?: string; svg?: string };
};
/** Dossier de rangement (les liens publics ne changent pas) ; `files` = fichiers en ligne dedans */
type FolderRow = { id: string; name: string; parent: string | null; created: number; files: number };
/** Glisser-déposer interne d'un fichier vers un dossier */
const DRAG = "application/x-cdn-file";
type TrashRow = { id: string; name: string; ext: string; size: number; owner: string; deletedAt: number; purgeAt: number };
type Token = { hash: string; label: string; created: number; lastUsed: number | null; prefix: string };
type Job = { key: string; name: string; size: number; sent: number; status: "en cours" | "fini" | "échec"; error?: string; url?: string; share?: string; file: File; upload?: string };

const KIND = (ext: string) =>
  /^(png|jpe?g|gif|webp|avif|bmp|ico)$/.test(ext) ? "image" : /^(mp4|m4v|webm|mov)$/.test(ext) ? "video"
    : /^(mp3|m4a|aac|ogg|oga|opus|wav|flac)$/.test(ext) ? "audio" : "file";

/** Durées de vie proposées à l'envoi */
const EXPIRY = ["never", "1h", "1d", "7d", "30d"] as const;

async function copy(text: string) {
  await navigator.clipboard.writeText(text);
  toast.success(messages().common.copied);
}

/** Files dropped anywhere on the page, or pasted outside a text field. True while files are held over the window. */
function useIncoming(add: (files: FileList) => void) {
  const [over, setOver] = useState(false);
  const latest = useRef(add);
  latest.current = add;
  useEffect(() => {
    const on = new AbortController();
    const listen = <K extends keyof WindowEventMap>(type: K, fn: (e: WindowEventMap[K]) => void) => window.addEventListener(type, fn, { signal: on.signal });
    const files = (e: DragEvent) => !!e.dataTransfer?.types.includes("Files");
    listen("dragover", (e) => { if (files(e)) { e.preventDefault(); setOver(true); } });
    // Without a related target, the pointer left the window
    listen("dragleave", (e) => { if (!e.relatedTarget) setOver(false); });
    listen("drop", (e) => {
      setOver(false);
      if (!files(e)) return;
      e.preventDefault();
      latest.current(e.dataTransfer!.files);
    });
    listen("paste", (e) => {
      if (!e.clipboardData?.files.length || (e.target as HTMLElement).closest?.("input,textarea,[role=dialog]")) return;
      e.preventDefault();
      latest.current(e.clipboardData.files);
    });
    return () => on.abort();
  }, []);
  return over;
}

/** Dimensions d'une image ou d'une vidéo, lues dans le navigateur (pour l'aperçu des vidéos dans les messageries). */
function dimensions(file: File): Promise<{ width?: number; height?: number }> {
  return new Promise((resolve) => {
    const url = URL.createObjectURL(file);
    const done = (d: { width?: number; height?: number }) => { URL.revokeObjectURL(url); resolve(d); };
    if (file.type.startsWith("image/")) {
      const img = new Image();
      img.onload = () => done({ width: img.naturalWidth, height: img.naturalHeight });
      img.onerror = () => done({});
      img.src = url;
    } else if (file.type.startsWith("video/")) {
      const v = document.createElement("video");
      v.preload = "metadata";
      v.onloadedmetadata = () => done({ width: v.videoWidth, height: v.videoHeight });
      v.onerror = () => done({});
      v.src = url;
    } else done({});
    setTimeout(() => done({}), 4000);
  });
}

function putChunk(url: string, blob: Blob, onProgress: (n: number) => void) {
  return new Promise<void>((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("PUT", url);
    xhr.upload.onprogress = (e) => onProgress(e.loaded);
    xhr.onload = () => (xhr.status < 300 ? resolve() : reject(new Error(JSON.parse(xhr.responseText || "{}").error ?? `HTTP ${xhr.status}`)));
    xhr.onerror = () => reject(new Error(messages().files.connectionLost));
    xhr.send(blob);
  });
}

export function FilesPanel({ files, trash, tokens, admin, all, cdnUrl, maxBytes, folders, current }: {
  files: FileRow[]; trash: TrashRow[]; tokens: Token[]; admin: boolean; all: boolean; cdnUrl: string; maxBytes: number;
  folders: FolderRow[]; current: string | null;
}) {
  const m = useT();
  const t = m.files;
  const router = useRouter();
  const { pending, run } = useAction();
  const [q, setQ] = useState("");
  const here = folders.find((f) => f.id === current);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [expires, setExpires] = useState("never");
  const input = useRef<HTMLInputElement>(null);
  const uploads = useRef<HTMLDivElement>(null);
  const update = (key: string, patch: Partial<Job>) => setJobs((js) => js.map((j) => (j.key === key ? { ...j, ...patch } : j)));

  const send = useCallback(async (job: Job) => {
    const { file, key } = job;
    try {
      update(key, { status: "en cours", error: undefined });
      let upload = job.upload;
      let chunk = 50 * 1024 * 1024;
      let done: number[] = [];
      if (upload) {
        // Reprise : on ne renvoie que les morceaux manquants
        const r = await fetch(`/api/cdn/uploads/${upload}`);
        if (r.ok) done = (await r.json()).parts;
        else upload = undefined;
      }
      if (!upload) {
        const r = await fetch("/api/cdn/uploads", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ name: file.name, size: file.size, mime: file.type, expires, folder: current, ...(await dimensions(file)) }),
        });
        const j = await r.json();
        if (!r.ok) throw new Error(j.error);
        upload = j.id as string;
        chunk = j.chunk;
        update(key, { upload });
      }
      const parts = Math.ceil(file.size / chunk);
      let base = done.length * chunk;
      for (let p = 0; p < parts; p++) {
        if (done.includes(p)) continue;
        const blob = file.slice(p * chunk, Math.min(file.size, (p + 1) * chunk));
        const start = base;
        await putChunk(`/api/cdn/uploads/${upload}/${p}`, blob, (n) => update(key, { sent: Math.min(file.size, start + n) }));
        base += blob.size;
      }
      const r = await fetch(`/api/cdn/uploads/${upload}/complete`, { method: "POST" });
      const j = await r.json();
      if (!r.ok) throw new Error(j.error);
      update(key, { status: "fini", sent: file.size, url: j.url, share: j.share });
      router.refresh();
    } catch (e) {
      update(key, { status: "échec", error: e instanceof Error ? e.message : String(e) });
    }
  }, [expires, current, router]);

  const add = (list: FileList | File[]) => {
    const fresh: Job[] = [];
    for (const file of Array.from(list)) {
      if (file.size > maxBytes) { toast.error(t.tooBig(file.name, bytes(maxBytes))); continue; }
      if (file.size === 0) continue;
      fresh.push({ key: `${Date.now()}-${Math.random()}`, name: file.name, size: file.size, sent: 0, status: "en cours", file });
    }
    setJobs((js) => [...fresh, ...js]);
    // Deux envois en parallèle au plus
    (async () => {
      const queue = [...fresh];
      const worker = async () => { for (let j = queue.shift(); j; j = queue.shift()) await send(j); };
      await Promise.all([worker(), worker()]);
    })();
  };

  const over = useIncoming(add);
  const host = cdnUrl.replace("https://", "");
  const inside = folders.filter((f) => f.parent === current);
  const s = q.trim().toLowerCase();
  const shown = files.filter((f) => !s || f.name.toLowerCase().includes(s));
  const choose = <Button onClick={() => input.current?.click()}><Upload /> {t.upload}</Button>;
  const active = jobs.some((j) => j.status === "en cours");
  useEffect(() => { if (jobs.length > 0) uploads.current?.scrollIntoView({ block: "nearest" }); }, [jobs.length]);

  return (
    <>
      <PageHeader
        title={t.title} description={t.subtitle(host)}
        actions={
          <>
            {!all && (
              <Button variant="outline" loading={pending} onClick={async () => {
                const name = await ask.text({ title: t.newFolder, label: t.name, action: t.create });
                if (name) run(() => cdnFolderCreate(name, current));
              }}><FolderPlus /> {t.newFolder}</Button>
            )}
            {choose}
          </>
        }
      />
      <input ref={input} type="file" multiple hidden onChange={(e) => { if (e.target.files) add(e.target.files); e.target.value = ""; }} />
      {over && (
        <div className="pointer-events-none fixed inset-2 z-50 grid place-items-center rounded-xl border-2 border-dashed border-primary bg-background/90 text-center animate-fade">
          <div><CloudUpload className="mx-auto mb-3 size-8 text-link" /><p className="text-base font-semibold">{here ? t.dropIn(here.name) : t.dropHere}</p></div>
        </div>
      )}

      <div className="grid gap-4 sm:gap-5">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-3 rounded-xl border border-dashed border-input px-4 py-3 sm:px-5">
          <CloudUpload className="size-5 shrink-0 text-muted-foreground max-sm:hidden" />
          <p className="min-w-0 flex-1 basis-56 text-muted-foreground"><span className="pointer-coarse:hidden"><span className="text-foreground">{t.drop}</span> </span>{t.limit(bytes(maxBytes))}</p>
          <Select value={expires} onChange={setExpires} aria-label={t.expiration} className="w-full sm:w-48" options={EXPIRY.map((v) => ({ value: v, label: t.expiry[v] }))} />
        </div>

        {jobs.length > 0 && (
          <div ref={uploads}>
            <Section title={t.uploads} className="border-t" actions={!active && <IconButton label={t.hideUploads} onClick={() => setJobs([])}><X /></IconButton>}>
              <ul className="divide-y">{jobs.map((j) => <JobRow key={j.key} j={j} onResume={() => send(j)} />)}</ul>
            </Section>
          </div>
        )}

        {(here || admin || files.length >= SEARCH_FROM) && (
          <div className="flex flex-wrap items-center gap-3">
            {here && <Trail folders={folders} current={here.id} />}
            {admin && !here && (
              <Segmented label={t.whose} value={all ? "all" : "mine"} onChange={(v) => router.push(v === "all" ? "/files?all=1" : "/files")}
                items={[{ value: "mine", label: t.mine }, { value: "all", label: t.everyone }]} />
            )}
            {files.length >= SEARCH_FROM && <SearchInput value={q} onChange={setQ} placeholder={t.search} className="w-full sm:ml-auto sm:w-64" />}
          </div>
        )}

        {!all && !s && inside.length > 0 && (
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
            {inside.map((f) => <FolderTile key={f.id} f={f} folders={folders} />)}
          </div>
        )}

        {files.length === 0 ? (
          <Card>{here
            ? <EmptyState icon={Folder} title={t.emptyFolder} hint={t.emptyFolderHint} />
            : <EmptyState icon={CloudUpload} title={t.empty} hint={t.emptyHint} action={choose} />}</Card>
        ) : shown.length === 0 ? <Card><EmptyState title={t.noMatch(q.trim())} /></Card> : (
          <div className="grid gap-3 sm:grid-cols-2 sm:gap-4 lg:grid-cols-3 xl:grid-cols-4">
            {shown.map((f) => <FileCard key={f.id} f={f} showOwner={all} folders={all ? null : folders} />)}
          </div>
        )}

        {trash.length > 0 && <Trash items={trash} showOwner={all} />}
        <Tokens tokens={tokens} cdnUrl={cdnUrl} />
      </div>
    </>
  );
}

/** Below, everything is in sight */
const SEARCH_FROM = 10;

const iso = (ms: number) => new Date(ms).toISOString();

function JobRow({ j, onResume }: { j: Job; onResume: () => void }) {
  const t = useT().files;
  const done = Math.floor((100 * j.sent) / j.size);
  return (
    <li className="flex min-h-13 flex-wrap items-center gap-x-3 gap-y-2 px-4 py-2 sm:px-5">
      {j.status === "fini" ? <CircleCheck className="size-4 shrink-0 text-success-text" /> : j.status === "échec" ? <CircleX className="size-4 shrink-0 text-destructive-text" /> : <Loader2 className="size-4 shrink-0 animate-spin text-link" />}
      <span className="min-w-0 flex-1 truncate" title={j.name}>{j.name}</span>
      {j.status === "en cours" && (
        <span className="flex w-40 items-center gap-3 sm:w-56">
          <Progress value={done} label={j.name} className="flex-1" />
          <span className="w-10 text-right text-xs text-muted-foreground tabular-nums">{pct(done)}</span>
        </span>
      )}
      {j.status === "échec" && (
        <>
          <span className="text-destructive-text">{j.error}</span>
          <Button size="sm" variant="outline" onClick={onResume}><RotateCw /> {t.resume}</Button>
        </>
      )}
      {j.status === "fini" && j.url && (
        <span className="flex gap-2">
          <Button size="sm" variant="outline" onClick={() => copy(j.url!)}><Copy /> {t.copyLink}</Button>
          <Button size="sm" variant="ghost" onClick={() => copy(j.share!)}><Link2 /> {t.copyShareLink}</Button>
        </span>
      )}
    </li>
  );
}

/** Zone où déposer un fichier glissé depuis la grille (dossier, élément du fil d'Ariane) */
function useDrop(target: string | null) {
  const { run } = useAction();
  const [over, setOver] = useState(false);
  return {
    over,
    props: {
      onDragOver: (e: React.DragEvent) => { if (e.dataTransfer.types.includes(DRAG)) { e.preventDefault(); setOver(true); } },
      onDragLeave: () => setOver(false),
      onDrop: (e: React.DragEvent) => {
        const id = e.dataTransfer.getData(DRAG);
        setOver(false);
        if (id) { e.preventDefault(); run(() => cdnFileMove([id], target)); }
      },
    },
  };
}

/** Path from the root to the open folder; each step accepts a file dragged onto it */
function Trail({ folders, current }: { folders: FolderRow[]; current: string }) {
  const t = useT().files;
  const out: FolderRow[] = [];
  for (let f = folders.find((x) => x.id === current); f && out.length < 20; f = folders.find((x) => x.id === f!.parent)) out.unshift(f);
  return (
    <nav aria-label={t.path} className="-ml-2 flex min-w-0 flex-wrap items-center gap-0.5">
      <Crumb id={null} label={t.myFiles} active={false} />
      {out.map((f) => (
        <span key={f.id} className="flex min-w-0 items-center gap-0.5">
          <ChevronRight className="size-4 shrink-0 text-muted-foreground" />
          <Crumb id={f.id} label={f.name} active={f.id === current} />
        </span>
      ))}
    </nav>
  );
}

function Crumb({ id, label, active }: { id: string | null; label: string; active: boolean }) {
  const { over, props } = useDrop(id);
  return (
    <Link href={id ? `/files?folder=${id}` : "/files"} aria-current={active ? "page" : undefined} {...props}
      className={cn("flex h-9 min-w-0 items-center rounded-md px-2 transition-colors pointer-coarse:h-10",
        active ? "font-medium" : "text-muted-foreground hover:bg-muted hover:text-foreground", over && "bg-accent text-accent-foreground ring-1 ring-primary")}>
      <span className="max-w-64 truncate">{label}</span>
    </Link>
  );
}

function FolderTile({ f, folders }: { f: FolderRow; folders: FolderRow[] }) {
  const t = useT().files;
  const { pending, run } = useAction();
  const { over, props } = useDrop(f.id);
  const [moving, setMoving] = useState(false);
  const subs = folders.filter((x) => x.parent === f.id).length;
  const parent = folders.find((x) => x.id === f.parent);
  return (
    <Card {...props} className={cn("relative flex items-center gap-3 py-2.5 pr-2 pl-4 transition-colors hover:border-input hover:bg-muted/40", over && "border-primary bg-accent")}>
      <Folder className="size-5 shrink-0 text-link" />
      <div className="min-w-0 flex-1">
        <Link href={`/files?folder=${f.id}`} title={f.name} className="block truncate font-medium outline-none after:absolute after:inset-0 after:rounded-xl focus-visible:after:outline-2 focus-visible:after:outline-offset-2 focus-visible:after:outline-ring">{f.name}</Link>
        <div className="truncate text-xs text-muted-foreground">{[t.fileCount(f.files), subs > 0 && t.folderCount(subs)].filter(Boolean).join(", ")}</div>
      </div>
      <span className="relative z-10">
        <MoreMenu label={t.actionsFor(f.name)} loading={pending}>
          <MenuItem icon={Pencil} onSelect={async () => {
            const name = await ask.text({ title: t.renameTitle(f.name), label: t.name, value: f.name, action: t.rename });
            if (name) run(() => cdnFolderRename(f.id, name));
          }}>{t.rename}</MenuItem>
          <MenuItem icon={FolderInput} onSelect={() => setMoving(true)}>{t.move}</MenuItem>
          <MenuSeparator />
          <MenuItem icon={Trash2} danger onSelect={async () => {
            if (await ask.confirm({ title: t.deleteFolderTitle(f.name), text: t.deleteFolderText(parent?.name ?? null), action: t.deleteFolder, danger: true })) run(() => cdnFolderDelete(f.id));
          }}>{t.deleteFolder}</MenuItem>
        </MoreMenu>
      </span>
      {moving && (
        <MoveDialog title={t.moveTitle(f.name)} folders={folders} from={f.parent} exclude={f.id}
          onClose={() => setMoving(false)} onPick={(to) => { setMoving(false); run(() => cdnFolderMove(f.id, to)); }} />
      )}
    </Card>
  );
}

/** Choix d'un dossier de destination (arborescence) ; `exclude` : un dossier et ses descendants (déplacement de dossier) */
function MoveDialog({ title, folders, from, exclude, onPick, onClose }: {
  title: string; folders: FolderRow[]; from: string | null; exclude?: string; onPick: (to: string | null) => void; onClose: () => void;
}) {
  const t = useT().files;
  const rows: { id: string | null; label: string; depth: number }[] = [{ id: null, label: t.myFiles, depth: 0 }];
  const add = (parent: string | null, depth: number) => {
    for (const f of folders.filter((x) => x.parent === parent && x.id !== exclude)) { rows.push({ id: f.id, label: f.name, depth }); add(f.id, depth + 1); }
  };
  add(null, 1);
  return (
    <Dialog open onClose={onClose} title={title} description={t.linkUnchanged} size="sm">
      <div className="grid">
        {rows.map(({ id, label, depth }) => (
          <button key={id ?? "root"} type="button" disabled={id === from} onClick={() => onPick(id)} style={{ paddingLeft: `${depth * 20 + 10}px` }}
            className="flex min-h-10 w-full items-center gap-2.5 rounded-md pr-3 text-left transition-colors hover:bg-muted disabled:text-muted-foreground disabled:hover:bg-transparent">
            {id === null ? <House className="size-4 shrink-0 text-muted-foreground" /> : <Folder className="size-4 shrink-0 text-link" />}
            <span className="truncate">{label}</span>{id === from && <span className="ml-auto text-xs">{t.here}</span>}
          </button>
        ))}
      </div>
    </Dialog>
  );
}

/** The server only knows the id of the owner: at least one's own files say so */
function useOwnerName() {
  const { me } = usePage();
  const { you } = useT().files;
  return (id: string) => (id === me.discordId ? you : id);
}

function Trash({ items, showOwner }: { items: TrashRow[]; showOwner: boolean }) {
  const ownerName = useOwnerName();
  const t = useT().files;
  const { pending, run } = useAction();
  const [open, setOpen] = useState(false);
  return (
    <Card className="overflow-hidden">
      <button type="button" aria-expanded={open} onClick={() => setOpen((v) => !v)} className="flex min-h-13 w-full items-center gap-3 px-4 py-2.5 text-left outline-offset-[-2px] transition-colors hover:bg-muted/40 sm:px-5">
        <Trash2 className="size-4 shrink-0 text-muted-foreground" />
        <span className="min-w-0 flex-1"><span className="font-semibold">{t.trash}</span> <span className="text-muted-foreground">{t.trashSummary(items.length, bytes(items.reduce((n, f) => n + f.size, 0)))}</span></span>
        <ChevronRight className={cn("size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")} />
      </button>
      {open && (
        <ul className="divide-y border-t">
          {items.map((f) => (
            <li key={f.id} className="flex items-center gap-3 px-4 py-2.5 sm:px-5">
              <div className="min-w-0 flex-1">
                <div className="truncate" title={f.name}>{f.name}</div>
                <div className="truncate text-xs text-muted-foreground">{[bytes(f.size), showOwner && ownerName(f.owner), t.trashDates(timeAgo(iso(f.deletedAt)), timeAgo(iso(f.purgeAt)))].filter(Boolean).join(" · ")}</div>
              </div>
              <Button size="sm" variant="outline" disabled={pending} onClick={() => run(() => cdnRestore(f.id))}><RotateCcw /> {t.restore}</Button>
              <IconButton label={t.purgeLabel(f.name)} hint={t.purge} disabled={pending} onClick={async () => {
                if (await ask.confirm({ title: t.purgeTitle(f.name), text: t.purgeText, action: t.purge, danger: true })) run(() => cdnPurge(f.id));
              }}><Trash2 /></IconButton>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

/** What stands for the file: its picture, the first lines of a text, or its type */
function Preview({ f }: { f: FileRow }) {
  const k = KIND(f.ext);
  if (k === "image") return <img src={f.url} alt="" loading="lazy" className="size-full object-cover" />;
  if (k === "video") return (
    <>
      <video src={`${f.url}#t=0.5`} preload="metadata" muted className="size-full object-cover" />
      <span className="absolute bottom-2 left-2 grid size-6 place-items-center rounded-sm bg-black/60 text-white"><Video className="size-3.5" /></span>
    </>
  );
  if (f.preview?.svg) return <img src={f.preview.svg} alt="" loading="lazy" className="absolute inset-0 size-full object-contain p-6" />;
  if (f.preview?.text) return <pre className="absolute inset-0 overflow-hidden px-4 py-3 font-mono text-[11px] leading-normal text-muted-foreground [mask-image:linear-gradient(to_bottom,#000_55%,transparent)]">{f.preview.text}</pre>;
  const Icon = k === "audio" ? FileAudio : FileIcon;
  return <Icon className="size-8 text-muted-foreground" />;
}

function FileCard({ f, showOwner, folders }: { f: FileRow; showOwner: boolean; folders: FolderRow[] | null }) {
  const ownerName = useOwnerName();
  const t = useT().files;
  const { pending, run } = useAction();
  const [gif, setGif] = useState(false);
  const [moving, setMoving] = useState(false);
  const k = KIND(f.ext);
  return (
    <>
      <Card className="flex flex-col overflow-hidden" draggable={folders !== null}
        onDragStart={(e) => { e.dataTransfer.setData(DRAG, f.id); e.dataTransfer.effectAllowed = "move"; }}>
        <a href={f.share} target="_blank" rel="noreferrer" aria-label={t.openFile(f.name)} className="relative grid h-36 shrink-0 place-items-center overflow-hidden border-b bg-muted/60 outline-offset-[-3px]"><Preview f={f} /></a>
        <div className="flex flex-1 flex-col gap-3 p-3.5">
          <div className="min-w-0 flex-1">
            <div className="truncate font-medium" title={f.name}>{f.name}</div>
            <div className="text-xs text-muted-foreground">{[bytes(f.size), t.views(f.views), timeAgo(iso(f.created))].join(" · ")}</div>
            {showOwner && <div className="truncate text-xs text-muted-foreground" title={f.owner}>{ownerName(f.owner)}</div>}
            {f.expires && <Badge variant="warning" className="mt-1.5">{t.expires(timeAgo(iso(f.expires)))}</Badge>}
          </div>
          <div className="flex gap-1.5">
            <Button size="sm" variant="outline" className="flex-1" onClick={() => copy(f.url)}><Copy /> {t.copyLink}</Button>
            <MoreMenu label={t.actionsFor(f.name)} loading={pending}>
              <MenuItem asChild><a href={f.share} target="_blank" rel="noreferrer"><ExternalLink /> {t.openShare}</a></MenuItem>
              <MenuItem icon={Link2} onSelect={() => copy(f.share)}>{t.copyShareLink}</MenuItem>
              <MenuItem asChild><a href={f.url} download={f.name}><Download /> {t.download}</a></MenuItem>
              {(k === "video" || k === "image") && f.ext !== "gif" && <MenuItem icon={ImagePlay} onSelect={() => setGif(true)}>{t.toGif}</MenuItem>}
              <MenuSeparator />
              {folders && (
                <>
                  <MenuItem icon={Pencil} onSelect={async () => {
                    const name = await ask.text({ title: t.renameTitle(f.name), label: t.name, value: f.name, hint: t.linkUnchanged, action: t.rename });
                    if (name) run(() => cdnFileRename(f.id, name));
                  }}>{t.rename}</MenuItem>
                  <MenuItem icon={FolderInput} onSelect={() => setMoving(true)}>{t.move}</MenuItem>
                </>
            )}
            <MenuItem icon={Trash2} danger onSelect={async () => {
              if (await ask.confirm({ title: t.deleteTitle(f.name), text: t.deleteText, action: t.delete, danger: true })) run(() => cdnDelete(f.id));
            }}>{t.delete}</MenuItem>
          </MoreMenu>
        </div>
      </div>
    </Card>
    {/* Beside the card: a drag inside a dialog would otherwise count as a drag of the file */}
    {gif && <GifDialog f={f} onClose={() => setGif(false)} />}
    {moving && folders && (
      <MoveDialog title={t.moveTitle(f.name)} folders={folders} from={f.folder}
        onClose={() => setMoving(false)} onPick={(to) => { setMoving(false); run(() => cdnFileMove([f.id], to)); }} />
    )}
    </>
  );
}

function GifDialog({ f, onClose }: { f: FileRow; onClose: () => void }) {
  const m = useT();
  const t = m.files.gif;
  const router = useRouter();
  const video = useRef<HTMLVideoElement>(null);
  const isVideo = KIND(f.ext) === "video";
  const [start, setStart] = useState(0);
  const [duration, setDuration] = useState(5);
  const [length, setLength] = useState<number | null>(null);
  const [width, setWidth] = useState("480");
  const [fps, setFps] = useState("15");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ url: string; share: string; size: number } | null>(null);

  const create = async () => {
    setBusy(true);
    try {
      const r = await fetch(`/api/cdn/files/${f.id}/gif`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ start, duration, width: Number(width), fps: Number(fps) }),
      });
      const j = await r.json();
      if (!r.ok) throw new Error(j.error);
      setResult(j);
      router.refresh();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : messages().files.error);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open onClose={onClose} title={m.files.toGif} description={result ? undefined : f.name} locked={busy}
      footer={result ? (
        <>
          <Button variant="outline" onClick={() => setResult(null)}>{t.redo}</Button>
          <Button onClick={() => copy(result.url)}><Copy /> {m.files.copyLink}</Button>
        </>
      ) : (
        <>
          <Button variant="outline" disabled={busy} onClick={onClose}>{m.common.cancel}</Button>
          <Button loading={busy} onClick={create}>{busy ? t.converting : t.create}</Button>
        </>
      )}
    >
      {result ? (
        <div className="grid justify-items-center gap-3">
          <img src={result.url} alt={f.name} className="max-h-80 rounded-lg" />
          <p className="text-center text-pretty text-muted-foreground">{bytes(result.size)}{result.size > 10 * 1024 * 1024 && `. ${t.tooBigForChats}`}</p>
        </div>
      ) : (
        <div className="grid gap-4">
          {isVideo && (
            <>
              <video ref={video} src={f.url} controls muted playsInline preload="metadata" className="max-h-64 w-full rounded-lg bg-black"
                onLoadedMetadata={(e) => { const d = e.currentTarget.duration; if (Number.isFinite(d)) { setLength(d); setDuration(Math.min(5, Math.floor(d * 10) / 10)); } }} />
              <div className="grid grid-cols-2 gap-4">
                <Field label={t.start}>
                  {(id) => (
                    <div className="flex gap-2">
                      <Input id={id} type="number" min={0} step={0.1} value={start} onChange={(e) => setStart(Number(e.target.value))} />
                      <Button variant="outline" type="button" title={t.hereTitle} onClick={() => setStart(Math.round((video.current?.currentTime ?? 0) * 10) / 10)}>{t.here}</Button>
                    </div>
                  )}
                </Field>
                <Field label={t.duration(duration.toLocaleString(locale(), { minimumFractionDigits: 1, maximumFractionDigits: 1 }))}>
                  {(id) => <input id={id} type="range" min={0.5} max={Math.min(30, length ?? 30)} step={0.5} value={duration} onChange={(e) => setDuration(Number(e.target.value))} className="h-9 w-full accent-primary" />}
                </Field>
              </div>
            </>
          )}
          <div className="grid grid-cols-2 gap-4">
            <Field label={t.width}>
              {(id) => <Select id={id} value={width} onChange={setWidth} options={[["320", t.light], ["480", t.recommended], ["640"], ["800", t.heavy]].map(([v, note]) => ({ value: v, label: `${v} px${note ? ` (${note})` : ""}` }))} />}
            </Field>
            {isVideo && (
              <Field label={t.fps}>
                {(id) => <Select id={id} value={fps} onChange={setFps} options={[["10", t.light], ["15", t.recommended], ["20"], ["25", t.heavy]].map(([v, note]) => ({ value: v, label: note ? `${v} (${note})` : v }))} />}
              </Field>
            )}
          </div>
        </div>
      )}
    </Dialog>
  );
}

function Tokens({ tokens, cdnUrl }: { tokens: Token[]; cdnUrl: string }) {
  const m = useT();
  const t = m.files.tokens;
  const { pending, run } = useAction();
  const [creating, setCreating] = useState(false);
  const [fresh, setFresh] = useState<string | null>(null);
  const create = async () => {
    const label = await ask.text({ title: t.create, text: t.createText, label: m.files.name, placeholder: t.namePlaceholder, action: t.create });
    if (!label) return;
    setCreating(true);
    try {
      setFresh(await cdnTokenCreate(label));
    } catch (err) {
      toast.error(err instanceof Error ? err.message : messages().files.error);
    } finally {
      setCreating(false);
    }
  };
  return (
    <Section title={t.title} description={t.description} className="border-t" actions={<Button size="sm" variant="outline" loading={creating} onClick={create}><Plus /> {t.create}</Button>}>
      <ul className="divide-y">
        {tokens.map((tok) => (
          <li key={tok.hash} className="flex min-h-13 items-center gap-3 px-4 py-2 sm:px-5">
            <KeyRound className="size-4 shrink-0 text-muted-foreground" />
            <div className="min-w-0 flex-1">
              <div className="truncate font-medium">{tok.label}</div>
              <div className="truncate text-xs text-muted-foreground"><span className="font-mono">{tok.prefix}…</span> · {tok.lastUsed ? t.usedAgo(timeAgo(iso(tok.lastUsed))) : t.neverUsed}</div>
            </div>
            <Button size="sm" variant="ghost" disabled={pending} aria-label={t.revokeLabel(tok.label)} onClick={async () => {
              if (await ask.confirm({ title: t.revokeTitle(tok.label), text: t.revokeText, action: t.revoke, danger: true })) run(() => cdnTokenRevoke(tok.hash));
            }}>{t.revoke}</Button>
          </li>
        ))}
        {tokens.length === 0 && <li className="px-4 py-4 text-muted-foreground sm:px-5">{t.none}</li>}
      </ul>
      {fresh && <TokenDialog token={fresh} cdnUrl={cdnUrl} onClose={() => setFresh(null)} />}
    </Section>
  );
}

/** A new token, shown this once: the token, a ready-made ShareX file, a curl command */
function TokenDialog({ token, cdnUrl, onClose }: { token: string; cdnUrl: string; onClose: () => void }) {
  const t = useT().files.tokens;
  const host = cdnUrl.replace("https://", "");
  const download = () => {
    const sxcu = JSON.stringify({
      Version: "17.0.0", Name: host, DestinationType: "ImageUploader, TextUploader, FileUploader",
      RequestMethod: "POST", RequestURL: `${cdnUrl}/api/upload`, Parameters: { name: "{filename}" },
      Headers: { Authorization: `Bearer ${token}` }, Body: "Binary", URL: "{json:url}", DeletionURL: "{json:delete}", ErrorMessage: "{json:error}",
    }, null, 2);
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([sxcu], { type: "application/json" }));
    a.download = `${host}.sxcu`;
    a.click();
    URL.revokeObjectURL(a.href);
  };
  const curl = `curl -H "Authorization: Bearer ${token}" --data-binary @${t.exampleFile} "${cdnUrl}/api/upload?name=${t.exampleFile}"`;
  const box = (text: string) => (
    <div className="flex items-start gap-1 rounded-md border bg-code py-1 pr-1 pl-3"><code className={cn(codeClass, "min-w-0 flex-1 py-1.5 break-all")}>{text}</code><CopyButton value={text} /></div>
  );
  return (
    <Dialog open locked onClose={onClose} title={t.freshTitle} description={t.freshHint} footer={<Button onClick={onClose}>{t.done}</Button>}>
      <div className="grid gap-5">
        {box(token)}
        <div>
          <h3 className="font-medium">ShareX</h3>
          <p className="mt-0.5 mb-2 text-muted-foreground">{t.sharexHint}</p>
          <Button variant="outline" onClick={download}><Download /> {t.sharexFile}</Button>
        </div>
        <div>
          <h3 className="font-medium">{t.otherTools}</h3>
          <p className="mt-0.5 mb-2 text-muted-foreground">{t.help(<code key="json" className="font-mono text-xs">{"{ url, share, delete }"}</code>)}</p>
          {box(curl)}
        </div>
      </div>
    </Dialog>
  );
}
