import { useCallback, useRef, useState } from "react";
import { Link } from "@/lib/nav";
import { useRouter } from "@/lib/nav";
import {
  Check, ChevronDown, ChevronRight, CloudUpload, Copy, Download, Eye, FileIcon, FileAudio, FileVideo, Folder, FolderInput, FolderPlus, House,
  ImagePlay, KeyRound, Link2, Loader2, Pencil, Plus, RotateCcw, RotateCw, Trash2, X,
} from "lucide-react";
import { toast } from "sonner";
import {
  cdnDelete, cdnFileMove, cdnFileRename, cdnFolderCreate, cdnFolderDelete, cdnFolderMove, cdnFolderRename, cdnPurge, cdnRestore,
  cdnTokenCreate, cdnTokenRevoke,
} from "./actions";
import { useAction } from "@/components/use-action";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Select } from "@/components/ui/input";
import { bytes, locale, messages, pct, timeAgo, useT } from "@/lib/i18n";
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

/** `what` : nom déjà traduit de ce qui est copié (lien par défaut) */
async function copy(text: string, what = messages().files.link) {
  await navigator.clipboard.writeText(text);
  toast.success(messages().files.copied(what));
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
  const t = useT();
  const router = useRouter();
  const here = folders.find((f) => f.id === current);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [expires, setExpires] = useState("never");
  const [drag, setDrag] = useState(false);
  const input = useRef<HTMLInputElement>(null);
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
      if (file.size > maxBytes) { toast.error(t.files.tooBig(file.name, bytes(maxBytes))); continue; }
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

  return (
    <div className="grid gap-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{t.files.title}</h1>
          <p className="text-sm text-muted-foreground">{t.files.subtitle(cdnUrl.replace("https://", ""))}</p>
        </div>
        {admin && (
          <Link href={all ? "/files" : "/files?all=1"} className="text-sm text-muted-foreground hover:text-foreground">
            {all ? t.files.onlyMine : t.files.everyone}
          </Link>
        )}
      </div>

      <div
        onDragOver={(e) => { if (!e.dataTransfer.types.includes("Files")) return; e.preventDefault(); setDrag(true); }}
        onDragLeave={() => setDrag(false)}
        onDrop={(e) => { e.preventDefault(); setDrag(false); add(e.dataTransfer.files); }}
        onPaste={(e) => e.clipboardData.files.length && add(e.clipboardData.files)}
        className={cn("grid place-items-center gap-3 rounded-xl border-2 border-dashed p-8 text-center transition",
          drag ? "border-primary bg-primary/5" : "border-border hover:border-primary/50")}
      >
        <CloudUpload className="size-8 text-primary" />
        <div>
          <p className="font-medium">{t.files.drop}{here && t.files.dropIn(here.name)}</p>
          <p className="text-xs text-muted-foreground">{t.files.limit(bytes(maxBytes))}</p>
        </div>
        <div className="flex flex-wrap items-center justify-center gap-2">
          <Button onClick={() => input.current?.click()}><Plus /> {t.files.choose}</Button>
          <Select value={expires} onChange={(e) => setExpires(e.target.value)} className="h-9 w-40" aria-label={t.files.expiration}>
            {EXPIRY.map((v) => <option key={v} value={v}>{t.files.expiry[v]}</option>)}
          </Select>
        </div>
        <input ref={input} type="file" multiple hidden onChange={(e) => { if (e.target.files) add(e.target.files); e.target.value = ""; }} />
      </div>

      {jobs.length > 0 && (
        <Card className="divide-y">
          {jobs.map((j) => (
            <div key={j.key} className="flex flex-wrap items-center gap-3 px-4 py-2.5 text-sm">
              {j.status === "fini" ? <Check className="size-4 text-success" /> : j.status === "échec" ? <X className="size-4 text-destructive" /> : <Loader2 className="size-4 animate-spin text-primary" />}
              <span className="min-w-0 flex-1 truncate">{j.name}</span>
              {j.status === "en cours" && (
                <div className="flex w-56 items-center gap-2">
                  <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted">
                    <div className="h-full rounded-full bg-primary transition-[width]" style={{ width: `${(100 * j.sent) / j.size}%` }} />
                  </div>
                  <span className="w-10 text-right text-xs tabular-nums text-muted-foreground">{pct(Math.floor((100 * j.sent) / j.size))}</span>
                </div>
              )}
              {j.status === "échec" && (
                <>
                  <span className="text-xs text-destructive">{j.error}</span>
                  <Button size="sm" variant="outline" onClick={() => send(j)}><RotateCw /> {t.files.resume}</Button>
                </>
              )}
              {j.status === "fini" && j.url && (
                <>
                  <Button size="sm" variant="outline" onClick={() => copy(j.url!)}><Copy /> {t.files.directLink}</Button>
                  <Button size="sm" variant="ghost" onClick={() => copy(j.share!, t.files.shareLink)}><Link2 /> {t.files.share}</Button>
                </>
              )}
            </div>
          ))}
        </Card>
      )}

      {!all && <Folders folders={folders} current={current} />}

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {files.map((f) => <FileCard key={f.id} f={f} showOwner={all} folders={all ? null : folders} />)}
        {files.length === 0 && (
          <Card className="p-8 text-center text-sm text-muted-foreground sm:col-span-2 lg:col-span-3">
            {here ? t.files.emptyFolder : t.files.empty}
          </Card>
        )}
      </div>

      {trash.length > 0 && <Trash items={trash} showOwner={all} />}
      <Tokens tokens={tokens} cdnUrl={cdnUrl} />
    </div>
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

/** Chemin du dossier courant jusqu'à la racine */
function trail(folders: FolderRow[], id: string | null) {
  const out: FolderRow[] = [];
  for (let f = folders.find((x) => x.id === id); f && out.length < 20; f = folders.find((x) => x.id === f!.parent)) out.unshift(f);
  return out;
}

function Folders({ folders, current }: { folders: FolderRow[]; current: string | null }) {
  const t = useT();
  const { pending, run } = useAction();
  const children = folders.filter((f) => f.parent === current);
  const create = () => {
    const name = prompt(t.files.newFolderName);
    if (name?.trim()) run(() => cdnFolderCreate(name.trim(), current));
  };
  return (
    <div className="grid gap-3">
      <div className="flex flex-wrap items-center gap-1 text-sm">
        <Crumb id={null} label={t.files.myFiles} active={current === null} />
        {trail(folders, current).map((f) => (
          <span key={f.id} className="flex items-center gap-1">
            <ChevronRight className="size-3.5 text-muted-foreground" />
            <Crumb id={f.id} label={f.name} active={f.id === current} />
          </span>
        ))}
        <Button size="sm" variant="outline" className="ml-auto" disabled={pending} onClick={create}><FolderPlus /> {t.files.newFolder}</Button>
      </div>
      {children.length > 0 && (
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          {children.map((f) => <FolderTile key={f.id} f={f} folders={folders} />)}
        </div>
      )}
    </div>
  );
}

function Crumb({ id, label, active }: { id: string | null; label: string; active: boolean }) {
  const { over, props } = useDrop(id);
  return (
    <Link href={id ? `/files?folder=${id}` : "/files"} {...props}
      className={cn("flex items-center gap-1.5 rounded-md px-2 py-1 transition hover:bg-muted",
        active ? "font-medium text-foreground" : "text-muted-foreground", over && "bg-primary/15 ring-1 ring-primary")}>
      {id === null && <House className="size-3.5" />}
      <span className="max-w-48 truncate">{label}</span>
    </Link>
  );
}

function FolderTile({ f, folders }: { f: FolderRow; folders: FolderRow[] }) {
  const t = useT();
  const { pending, run } = useAction();
  const { over, props } = useDrop(f.id);
  const [moving, setMoving] = useState(false);
  const subs = folders.filter((x) => x.parent === f.id).length;
  const parent = folders.find((x) => x.id === f.parent);
  return (
    <Card {...props} className={cn("group relative flex items-center gap-3 p-3 transition hover:border-primary/50", over && "border-primary bg-primary/10")}>
      <Link href={`/files?folder=${f.id}`} className="absolute inset-0 rounded-[inherit]" aria-label={t.files.openFolder(f.name)} />
      <Folder className="size-8 shrink-0 fill-primary/20 text-primary" />
      <div className="min-w-0 flex-1">
        <div className="truncate text-sm font-medium" title={f.name}>{f.name}</div>
        <div className="text-xs text-muted-foreground">
          {t.files.fileCount(f.files)}{subs > 0 && ` · ${t.files.folderCount(subs)}`}
        </div>
      </div>
      <div className="absolute top-1/2 right-2 flex -translate-y-1/2 rounded-md bg-card/95 opacity-0 shadow-sm transition group-focus-within:opacity-100 group-hover:opacity-100 max-sm:opacity-100">
        <Button size="icon" variant="ghost" className="size-7" title={t.files.rename} aria-label={t.files.rename} disabled={pending}
          onClick={() => { const n = prompt(t.files.folderRenamePrompt, f.name); if (n?.trim() && n.trim() !== f.name) run(() => cdnFolderRename(f.id, n.trim())); }}>
          <Pencil className="size-3.5" />
        </Button>
        <Button size="icon" variant="ghost" className="size-7" title={t.files.move} aria-label={t.files.move} disabled={pending} onClick={() => setMoving(true)}>
          <FolderInput className="size-3.5" />
        </Button>
        <Button size="icon" variant="ghost" className="size-7 hover:text-destructive" title={t.files.deleteFolder} aria-label={t.files.deleteFolder} disabled={pending}
          onClick={() => confirm(t.files.deleteFolderConfirm(f.name, parent?.name ?? null)) && run(() => cdnFolderDelete(f.id))}>
          <Trash2 className="size-3.5" />
        </Button>
      </div>
      {moving && (
        <MoveDialog title={t.files.moveFolderTitle(f.name)} folders={folders} from={f.parent} exclude={f.id}
          onClose={() => setMoving(false)} onPick={(to) => { setMoving(false); run(() => cdnFolderMove(f.id, to)); }} />
      )}
    </Card>
  );
}

/** Choix d'un dossier de destination (arborescence) ; `exclude` : un dossier et ses descendants (déplacement de dossier) */
function MoveDialog({ title, folders, from, exclude, onPick, onClose }: {
  title: string; folders: FolderRow[]; from: string | null; exclude?: string; onPick: (to: string | null) => void; onClose: () => void;
}) {
  const t = useT();
  const banned = new Set<string>();
  if (exclude) {
    const walk = (id: string) => { banned.add(id); folders.filter((f) => f.parent === id).forEach((f) => walk(f.id)); };
    walk(exclude);
  }
  const rows: { f: FolderRow; depth: number }[] = [];
  const add = (parent: string | null, depth: number) => {
    for (const f of folders.filter((x) => x.parent === parent && !banned.has(x.id))) { rows.push({ f, depth }); add(f.id, depth + 1); }
  };
  add(null, 1);
  const Row = ({ id, label, depth, icon }: { id: string | null; label: string; depth: number; icon: React.ReactNode }) => (
    <button type="button" disabled={id === from} onClick={() => onPick(id)} style={{ paddingLeft: `${depth * 18 + 10}px` }}
      className="flex w-full items-center gap-2 rounded-md py-1.5 pr-3 text-left text-sm transition hover:bg-muted disabled:cursor-default disabled:opacity-50 disabled:hover:bg-transparent">
      {icon}<span className="truncate">{label}</span>{id === from && <span className="ml-auto text-xs text-muted-foreground">{t.files.here}</span>}
    </button>
  );
  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-black/60 p-4 backdrop-blur-sm" onClick={onClose}>
      <Card className="grid w-full max-w-md gap-3 p-5" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center gap-2">
          <FolderInput className="size-4 text-primary" />
          <h2 className="truncate font-semibold">{title}</h2>
          <Button size="icon" variant="ghost" className="ml-auto" onClick={onClose} aria-label={t.files.close}><X /></Button>
        </div>
        <div className="max-h-80 overflow-y-auto rounded-lg border p-1">
          <Row id={null} label={t.files.myFiles} depth={0} icon={<House className="size-4 text-muted-foreground" />} />
          {rows.map(({ f, depth }) => <Row key={f.id} id={f.id} label={f.name} depth={depth} icon={<Folder className="size-4 fill-primary/20 text-primary" />} />)}
        </div>
        <p className="text-xs text-muted-foreground">{t.files.linkUnchanged}</p>
      </Card>
    </div>
  );
}

function Trash({ items, showOwner }: { items: TrashRow[]; showOwner: boolean }) {
  const t = useT();
  const { pending, run } = useAction();
  const [open, setOpen] = useState(false);
  const total = items.reduce((n, f) => n + f.size, 0);
  return (
    <Card>
      <button type="button" onClick={() => setOpen((v) => !v)} className="flex w-full cursor-pointer items-center gap-2 p-4 text-left">
        {open ? <ChevronDown className="size-4 text-muted-foreground" /> : <ChevronRight className="size-4 text-muted-foreground" />}
        <Trash2 className="size-4 text-muted-foreground" />
        <span className="font-medium">{t.files.trash}</span>
        <span className="text-sm text-muted-foreground">{t.files.trashSummary(items.length, bytes(total))}</span>
      </button>
      {open && (
        <div className="divide-y border-t">
          {items.map((f) => (
            <div key={f.id} className="flex flex-wrap items-center gap-3 px-4 py-2 text-sm">
              <span className="min-w-0 flex-1 truncate" title={f.name}>{f.name}</span>
              <span className="text-xs text-muted-foreground tabular-nums">{bytes(f.size)}</span>
              {showOwner && <span className="font-mono text-xs text-muted-foreground">{f.owner}</span>}
              <span className="text-xs text-muted-foreground">
                {t.files.trashDates(timeAgo(new Date(f.deletedAt).toISOString()), timeAgo(new Date(f.purgeAt).toISOString()))}
              </span>
              <Button size="sm" variant="outline" disabled={pending} onClick={() => run(() => cdnRestore(f.id))}><RotateCcw /> {t.files.restore}</Button>
              <Button size="sm" variant="ghost" disabled={pending} className="text-muted-foreground hover:text-destructive"
                onClick={() => confirm(t.files.purgeConfirm(f.name)) && run(() => cdnPurge(f.id))}>
                {t.files.purge}
              </Button>
            </div>
          ))}
        </div>
      )}
    </Card>
  );
}

/** Aperçu d'un fichier texte : premières lignes en police mono, fondu vers le bas, format en badge */
function TextTile({ text, label }: { text: string; label: string }) {
  return (
    <>
      <pre className="absolute inset-0 overflow-hidden px-3.5 py-3 text-left font-mono text-[10.5px] leading-normal text-muted-foreground transition-colors [mask-image:linear-gradient(to_bottom,#000_55%,transparent)] group-hover:text-foreground/85">
        {text}
      </pre>
      <span className="absolute right-2 bottom-2 rounded-md border bg-background/85 px-1.5 py-0.5 text-[10px] font-semibold tracking-wide text-muted-foreground uppercase">
        {label}
      </span>
    </>
  );
}

function FileCard({ f, showOwner, folders }: { f: FileRow; showOwner: boolean; folders: FolderRow[] | null }) {
  const t = useT();
  const { pending, run } = useAction();
  const [gif, setGif] = useState(false);
  const [moving, setMoving] = useState(false);
  const k = KIND(f.ext);
  return (
    <Card className="group overflow-hidden" draggable={folders !== null}
      onDragStart={(e) => { e.dataTransfer.setData(DRAG, f.id); e.dataTransfer.effectAllowed = "move"; }}>
      <a href={f.share} target="_blank" rel="noreferrer" className="relative grid h-40 place-items-center overflow-hidden bg-muted/40">
        {k === "image" ? (
          // eslint-disable-next-line @next/next/no-img-element
          <img src={f.url} alt={f.name} loading="lazy" className="size-full object-cover transition group-hover:scale-[1.02]" />
        ) : k === "video" ? (
          <video src={`${f.url}#t=0.5`} preload="metadata" muted className="size-full object-cover" />
        ) : k === "audio" ? <FileAudio className="size-10 text-muted-foreground" /> : f.preview?.svg ? (
          // eslint-disable-next-line @next/next/no-img-element
          <img src={f.preview.svg} alt={f.name} loading="lazy" className="absolute inset-0 size-full object-contain p-6 transition group-hover:scale-[1.02]" />
        ) : f.preview?.text ? (
          <TextTile text={f.preview.text} label={f.preview.label ?? f.ext} />
        ) : (
          <div className="grid place-items-center gap-1 text-muted-foreground"><FileIcon className="size-10" /><span className="text-xs font-semibold uppercase">{f.ext}</span></div>
        )}
        {k === "video" && <FileVideo className="absolute top-2 left-2 size-4 text-white drop-shadow" />}
      </a>
      <div className="grid gap-2 p-3">
        <div className="min-w-0">
          <div className="truncate text-sm font-medium" title={f.name}>{f.name}</div>
          <div className="flex flex-wrap items-center gap-x-2 text-xs text-muted-foreground">
            <span>{bytes(f.size)}</span>
            <span className="flex items-center gap-0.5"><Eye className="size-3" />{f.views}</span>
            <span>{timeAgo(new Date(f.created).toISOString())}</span>
            {f.expires && <Badge variant="warning">{t.files.expires(timeAgo(new Date(f.expires).toISOString()))}</Badge>}
            {showOwner && <span className="font-mono">{f.owner}</span>}
          </div>
        </div>
        <div className="flex gap-1">
          <Button size="sm" variant="outline" className="flex-1" onClick={() => copy(f.url)}><Copy /> {t.files.link}</Button>
          <Button size="sm" variant="ghost" title={t.files.copyShareLink} aria-label={t.files.copyShareLink} onClick={() => copy(f.share, t.files.shareLink)}><Link2 /></Button>
          {(k === "video" || k === "image") && f.ext !== "gif" && (
            <Button size="sm" variant="ghost" title={t.files.toGif} aria-label={t.files.toGif} onClick={() => setGif(true)}><ImagePlay /></Button>
          )}
          {folders && (
            <>
              <Button size="sm" variant="ghost" title={t.files.rename} aria-label={t.files.rename} disabled={pending}
                onClick={() => { const n = prompt(t.files.fileRenamePrompt, f.name); if (n?.trim() && n.trim() !== f.name) run(() => cdnFileRename(f.id, n.trim())); }}>
                <Pencil />
              </Button>
              <Button size="sm" variant="ghost" title={t.files.moveToFolder} aria-label={t.files.moveToFolder} onClick={() => setMoving(true)}><FolderInput /></Button>
            </>
          )}
          <a href={f.url} download={f.name} className="grid size-8 place-items-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground" aria-label={t.files.download}><Download className="size-4" /></a>
          <Button size="sm" variant="ghost" disabled={pending} className="text-muted-foreground hover:text-destructive" aria-label={t.files.delete}
            onClick={() => confirm(t.files.deleteConfirm(f.name)) && run(() => cdnDelete(f.id))}><Trash2 /></Button>
        </div>
      </div>
      {gif && <GifDialog f={f} onClose={() => setGif(false)} />}
      {moving && folders && (
        <MoveDialog title={t.files.moveFileTitle(f.name)} folders={folders} from={f.folder}
          onClose={() => setMoving(false)} onPick={(to) => { setMoving(false); run(() => cdnFileMove([f.id], to)); }} />
      )}
    </Card>
  );
}

function GifDialog({ f, onClose }: { f: FileRow; onClose: () => void }) {
  const t = useT();
  const router = useRouter();
  const video = useRef<HTMLVideoElement>(null);
  const isVideo = KIND(f.ext) === "video";
  const [start, setStart] = useState(0);
  const [duration, setDuration] = useState(5);
  const [length, setLength] = useState<number | null>(null);
  const [width, setWidth] = useState(480);
  const [fps, setFps] = useState(15);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ url: string; share: string; size: number } | null>(null);

  const create = async () => {
    setBusy(true);
    try {
      const r = await fetch(`/api/cdn/files/${f.id}/gif`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ start, duration, width, fps }),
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
    <div className="fixed inset-0 z-50 grid place-items-center bg-black/60 p-4 backdrop-blur-sm" onClick={onClose}>
      <Card className="grid w-full max-w-lg gap-4 p-5" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center gap-2">
          <ImagePlay className="size-4 text-primary" />
          <h2 className="font-semibold">{t.files.toGif}</h2>
          <span className="truncate text-sm text-muted-foreground">{f.name}</span>
          <Button size="icon" variant="ghost" className="ml-auto" onClick={onClose} aria-label={t.files.close}><X /></Button>
        </div>
        {result ? (
          <div className="grid gap-3">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src={result.url} alt="GIF" className="max-h-72 justify-self-center rounded-lg" />
            <p className="text-center text-xs text-muted-foreground">
              {bytes(result.size)}{result.size > 10 * 1024 * 1024 && ` · ${t.files.gif.tooBigForChats}`}
            </p>
            <div className="flex justify-center gap-2">
              <Button onClick={() => copy(result.url)}><Copy /> {t.files.gif.copyLink}</Button>
              <Button variant="outline" onClick={() => setResult(null)}>{t.files.gif.redo}</Button>
            </div>
          </div>
        ) : (
          <>
            {isVideo && (
              <div className="grid gap-2">
                <video ref={video} src={f.url} controls muted playsInline preload="metadata" className="max-h-64 w-full rounded-lg bg-black"
                  onLoadedMetadata={(e) => { const d = e.currentTarget.duration; if (Number.isFinite(d)) { setLength(d); setDuration(Math.min(5, Math.floor(d * 10) / 10)); } }} />
                <div className="grid grid-cols-2 gap-3">
                  <label className="grid gap-1 text-xs text-muted-foreground">
                    {t.files.gif.start}
                    <div className="flex gap-1">
                      <Input type="number" min={0} step={0.1} value={start} onChange={(e) => setStart(Number(e.target.value))} className="h-8" />
                      <Button size="sm" variant="outline" type="button" title={t.files.gif.hereTitle}
                        onClick={() => setStart(Math.round((video.current?.currentTime ?? 0) * 10) / 10)}>{t.files.gif.here}</Button>
                    </div>
                  </label>
                  <label className="grid gap-1 text-xs text-muted-foreground">
                    {t.files.gif.duration(duration.toLocaleString(locale(), { minimumFractionDigits: 1, maximumFractionDigits: 1 }))}
                    <input type="range" min={0.5} max={Math.min(30, length ?? 30)} step={0.5} value={duration}
                      onChange={(e) => setDuration(Number(e.target.value))} className="h-8 accent-[var(--primary)]" />
                  </label>
                </div>
              </div>
            )}
            <div className="grid grid-cols-2 gap-3">
              <label className="grid gap-1 text-xs text-muted-foreground">
                {t.files.gif.width}
                <Select value={width} onChange={(e) => setWidth(Number(e.target.value))} className="h-8">
                  <option value={320}>320 px ({t.files.gif.light})</option>
                  <option value={480}>480 px ({t.files.gif.recommended})</option>
                  <option value={640}>640 px</option>
                  <option value={800}>800 px ({t.files.gif.heavy})</option>
                </Select>
              </label>
              {isVideo && (
                <label className="grid gap-1 text-xs text-muted-foreground">
                  {t.files.gif.fps}
                  <Select value={fps} onChange={(e) => setFps(Number(e.target.value))} className="h-8">
                    <option value={10}>10 ({t.files.gif.light})</option>
                    <option value={15}>15 ({t.files.gif.recommended})</option>
                    <option value={20}>20</option>
                    <option value={25}>25 ({t.files.gif.smoothHeavy})</option>
                  </Select>
                </label>
              )}
            </div>
            <Button disabled={busy} onClick={create}>
              {busy ? <><Loader2 className="animate-spin" /> {t.files.gif.converting}</> : <><ImagePlay /> {t.files.gif.create}</>}
            </Button>
          </>
        )}
      </Card>
    </div>
  );
}

function Tokens({ tokens, cdnUrl }: { tokens: Token[]; cdnUrl: string }) {
  const t = useT();
  const router = useRouter();
  const { pending, run } = useAction();
  const [label, setLabel] = useState("ShareX");
  const [fresh, setFresh] = useState<string | null>(null);
  const sxcu = (token: string) => JSON.stringify({
    Version: "17.0.0", Name: cdnUrl.replace("https://", ""), DestinationType: "ImageUploader, TextUploader, FileUploader",
    RequestMethod: "POST", RequestURL: `${cdnUrl}/api/upload`, Parameters: { name: "{filename}" },
    Headers: { Authorization: `Bearer ${token}` }, Body: "Binary", URL: "{json:url}", DeletionURL: "{json:delete}", ErrorMessage: "{json:error}",
  }, null, 2);
  const download = (token: string) => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([sxcu(token)], { type: "application/json" }));
    a.download = `${cdnUrl.replace("https://", "")}.sxcu`;
    a.click();
    URL.revokeObjectURL(a.href);
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><KeyRound className="size-4 text-primary" /> {t.files.tokens.title}</CardTitle>
        <CardDescription>{t.files.tokens.description}</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4">
        <form className="flex flex-wrap gap-2" onSubmit={async (e) => {
          e.preventDefault();
          try {
            setFresh(await cdnTokenCreate(label));
            router.refresh();
          } catch (err) {
            toast.error(err instanceof Error ? err.message : messages().files.error);
          }
        }}>
          <Input value={label} onChange={(e) => setLabel(e.target.value)} placeholder={t.files.tokens.namePlaceholder} className="w-56" />
          <Button><Plus /> {t.files.tokens.create}</Button>
        </form>
        {fresh && (
          <div className="grid gap-3 rounded-lg border border-warning/40 bg-warning/10 p-3 text-sm">
            <div className="flex flex-wrap items-center gap-2">
              <code className="min-w-0 flex-1 truncate rounded bg-background/70 px-2 py-1 font-mono text-xs">{fresh}</code>
              <Button size="sm" variant="outline" onClick={() => copy(fresh, t.files.token)}><Copy /> {t.files.tokens.copy}</Button>
              <Button size="sm" onClick={() => download(fresh)}><Download /> {t.files.tokens.sharexFile}</Button>
            </div>
            <p className="text-xs text-muted-foreground">
              {t.files.tokens.help(
                <code key="post">POST {cdnUrl}/api/upload?name={t.files.tokens.exampleFile}</code>,
                <code key="auth">Authorization: Bearer &lt;{t.files.tokens.tokenPlaceholder}&gt;</code>,
                <code key="json">{"{ url, share, delete }"}</code>,
              )}
            </p>
            <code className="block overflow-x-auto rounded bg-background/70 p-2 font-mono text-[11px] whitespace-pre">{`curl -H "Authorization: Bearer ${fresh}" --data-binary @capture.png "${cdnUrl}/api/upload?name=capture.png"`}</code>
          </div>
        )}
        <div className="divide-y rounded-lg border">
          {tokens.map((tok) => (
            <div key={tok.hash} className="flex items-center gap-3 px-3 py-2 text-sm">
              <KeyRound className="size-4 shrink-0 text-muted-foreground" />
              <div className="flex min-w-0 flex-1 flex-col gap-x-3 sm:flex-row sm:items-center">
                <span className="truncate font-medium">{tok.label}</span>
                <span className="truncate text-xs text-muted-foreground">
                  <code>{tok.prefix}…</code>
                  <span className="sm:hidden"> · </span>
                  <span className="sm:ml-3">
                    {tok.lastUsed ? t.files.tokens.usedAgo(timeAgo(new Date(tok.lastUsed).toISOString())) : t.files.tokens.neverUsed}
                  </span>
                </span>
              </div>
              <Button size="sm" variant="ghost" disabled={pending} className="shrink-0 hover:text-destructive"
                onClick={() => confirm(t.files.tokens.revokeConfirm(tok.label)) && run(() => cdnTokenRevoke(tok.hash))}>{t.files.tokens.revoke}</Button>
            </div>
          ))}
          {tokens.length === 0 && <p className="px-3 py-3 text-xs text-muted-foreground">{t.files.tokens.none}</p>}
        </div>
      </CardContent>
    </Card>
  );
}
