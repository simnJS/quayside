import { useActionState, useEffect, useMemo, useRef, useState } from "react";
import { Ban, Eye, KeyRound, Loader2, Plus, Search, Trash2, UserCheck, UserPlus, UserRoundPlus, X } from "lucide-react";
import { toast } from "sonner";
import { grantAction, revokeAction, deleteUserAction, userActiveAction, userCreateAction, userPasswordAction, type ActionResult } from "../actions";
import { useAction } from "@/components/use-action";
import { Avatar } from "@/components/ui/avatar";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label, Select } from "@/components/ui/input";
import { CopyButton } from "@/components/copy-button";
import { DiscordIcon } from "@/components/discord-icon";
import { UserPicker } from "@/components/user-picker";
import { timeAgo, useT } from "@/lib/i18n";
import { site } from "@/lib/site";
import { cn } from "@/lib/utils";
import { isLocalId, type SignIn } from "@/lib/types";

type App = { slug: string; name: string };
type User = {
  name: string; username: string | null; discordId: string;
  /** Identifiant à taper pour une connexion par mot de passe */
  login: string;
  avatar: string | null; active: boolean;
  lastLogin: string | null; mailbox: string | null; access: string[];
  /** E-mail venu de Discord */
  email: string | null; emailVerified: boolean;
  /** null : serveur d'identité séparé, antérieur aux comptes locaux */
  signIn: SignIn | null;
};

/** Mot de passe temporaire à transmettre, gardé seulement le temps de l'afficher */
type Temporary = { name: string; username: string; password: string };

/** `passwords` : le serveur d'identité a des comptes locaux */
export function UsersPanel({ users, apps, passwords }: { users: User[]; apps: App[]; passwords: boolean }) {
  const t = useT();
  const [q, setQ] = useState("");
  const [temporary, setTemporary] = useState<Temporary | null>(null);
  const filtered = useMemo(() => {
    const s = q.toLowerCase();
    return users.filter((u) => !s || [u.name, u.username, u.discordId, u.mailbox, ...u.access].some((x) => x?.toLowerCase().includes(s)));
  }, [users, q]);
  const names = Object.fromEntries(apps.map((a) => [a.slug, a.name]));

  return (
    <div className="grid gap-6 lg:grid-cols-[340px_minmax(0,1fr)] [&>*]:min-w-0">
      <div className="grid h-fit gap-6 lg:sticky lg:top-20">
        {passwords && <CreateForm apps={apps} onCreated={setTemporary} />}
        <GrantForm apps={apps} />
      </div>
      {temporary && <TemporaryDialog {...temporary} onClose={() => setTemporary(null)} />}
      <Card>
        <CardHeader className="flex-row items-center justify-between gap-4">
          <div>
            <CardTitle>{t.users.title}</CardTitle>
            <CardDescription>{t.users.count(users.length)}</CardDescription>
          </div>
          <div className="relative w-48 sm:w-64">
            <Search className="pointer-events-none absolute top-2.5 left-2.5 size-4 text-muted-foreground" />
            <Input placeholder={t.users.search} value={q} onChange={(e) => setQ(e.target.value)} className="pl-8" />
          </div>
        </CardHeader>
        <CardContent className="p-0">
          <ul className="divide-y">
            {filtered.map((u) => <UserRow key={u.discordId} user={u} apps={apps} names={names} passwords={passwords} onPassword={setTemporary} />)}
            {filtered.length === 0 && <li className="p-8 text-center text-sm text-muted-foreground">{t.users.empty}</li>}
          </ul>
        </CardContent>
      </Card>
    </div>
  );
}

function CreateForm({ apps, onCreated }: { apps: App[]; onCreated: (t: Temporary) => void }) {
  const t = useT();
  const c = t.users.create;
  const { pending, run } = useAction();
  const [username, setUsername] = useState("");
  const [name, setName] = useState("");
  const [access, setAccess] = useState<string[]>([]);
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><UserRoundPlus className="size-4 text-primary" /> {c.title}</CardTitle>
        <CardDescription>{c.hint}</CardDescription>
      </CardHeader>
      <CardContent>
        <form
          className="grid gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            run(() => userCreateAction({ username, name, apps: access }), (r) => {
              if (!r.ok) return;
              if (r.temporaryPassword) onCreated({ name: name.trim() || username, username, password: r.temporaryPassword });
              setUsername("");
              setName("");
              setAccess([]);
            });
          }}
        >
          <div className="grid gap-1.5">
            <Label htmlFor="new-username">{c.username}</Label>
            <Input
              id="new-username" value={username} onChange={(e) => setUsername(e.target.value.trim().toLowerCase())} required
              minLength={2} maxLength={32} pattern="[a-z0-9][a-z0-9._\-]*" title={c.usernameRule} placeholder="alice"
              autoComplete="off" autoCapitalize="none" spellCheck={false}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="new-name">{c.name}</Label>
            <Input id="new-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={100} placeholder="Alice" autoComplete="off" />
          </div>
          <fieldset className="grid gap-1.5">
            <legend className="mb-1.5 text-xs font-medium text-muted-foreground">{c.services}</legend>
            <div className="flex max-h-40 flex-wrap gap-1.5 overflow-y-auto">
              {apps.map((a) => {
                const on = access.includes(a.slug);
                return (
                  <label
                    key={a.slug}
                    className={cn(
                      "flex cursor-pointer items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs transition has-focus-visible:ring-2 has-focus-visible:ring-ring/60",
                      on ? "border-primary/50 bg-primary/10" : "text-muted-foreground hover:bg-muted",
                    )}
                  >
                    <input
                      type="checkbox" checked={on} className="size-3 accent-[var(--primary)]"
                      onChange={() => setAccess((l) => (on ? l.filter((s) => s !== a.slug) : [...l, a.slug]))}
                    />
                    {a.name}
                  </label>
                );
              })}
            </div>
          </fieldset>
          <Button disabled={pending} className="mt-1">
            {pending ? <Loader2 className="animate-spin" /> : <Plus />} {c.submit}
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}

function TemporaryDialog({ name, username, password, onClose }: Temporary & { onClose: () => void }) {
  const t = useT().users.temporary;
  const dialog = useRef<HTMLDialogElement>(null);
  // Fenêtre native : focus gardé dedans, Échap la ferme. Pas de fermeture d'un clic à côté : il ne se réaffiche pas
  useEffect(() => dialog.current?.showModal(), []);
  const rows = [[t.site, location.origin], [t.username, username], [t.password, password]];
  return (
    <dialog
      ref={dialog} onClose={onClose} aria-labelledby="temporary-title"
      className="m-auto w-[calc(100%-2rem)] max-w-md rounded-xl border bg-card p-6 text-foreground shadow-2xl backdrop:bg-black/60 backdrop:backdrop-blur-sm"
    >
      <h3 id="temporary-title" className="flex items-center gap-2 font-semibold"><KeyRound className="size-4 shrink-0 text-primary" /> {t.title(name)}</h3>
      <p className="mt-2 text-sm text-muted-foreground">{t.hint}</p>
      <dl className="mt-4 grid gap-2 rounded-lg border bg-background/60 p-3 text-sm">
        {rows.map(([label, value]) => (
          <div key={label} className="flex items-center gap-3">
            <dt className="w-24 shrink-0 text-xs text-muted-foreground">{label}</dt>
            <dd className="min-w-0 flex-1 font-mono break-all">{value}</dd>
            <CopyButton value={value} />
          </div>
        ))}
      </dl>
      <div className="mt-5 flex justify-end">
        <Button onClick={() => dialog.current?.close()}>{t.done}</Button>
      </div>
    </dialog>
  );
}

function SignInBadges({ signIn }: { signIn: SignIn }) {
  const t = useT().users.signIn;
  return (
    <div className="mt-1 flex flex-wrap gap-1">
      {signIn.password && (
        <Badge variant={signIn.passwordChangeRequired ? "warning" : "outline"} title={signIn.passwordChangeRequired ? t.temporaryHint : undefined}>
          <KeyRound className="size-3" /> {signIn.passwordChangeRequired ? t.temporary : t.password}
        </Badge>
      )}
      {signIn.discord && site.discord && <Badge variant="outline" title={signIn.discordId ?? undefined}><DiscordIcon className="size-3" /> {t.discord}</Badge>}
      {!signIn.password && !(signIn.discord && site.discord) && <Badge variant="danger">{t.none}</Badge>}
    </div>
  );
}

function GrantForm({ apps }: { apps: App[] }) {
  const t = useT();
  const [, action, pending] = useActionState(async (prev: ActionResult | null, fd: FormData) => {
    const r = await grantAction(prev, fd);
    if (r.ok) toast.success(r.message);
    else toast.error(r.message);
    return r;
  }, null);
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><UserPlus className="size-4 text-primary" /> {t.users.grant.title}</CardTitle>
        <CardDescription>{site.discord ? t.users.grant.hintDiscord : t.users.grant.hint}</CardDescription>
      </CardHeader>
      <CardContent>
        <form action={action} className="grid gap-3">
          <div className="grid gap-1.5">
            <Label>{t.users.grant.user}</Label>
            <UserPicker name="discordId" size="md" placeholder={site.discord ? t.users.grant.userPlaceholderDiscord : t.users.grant.userPlaceholder} />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="app">{t.users.grant.service}</Label>
            <Select id="app" name="app" required defaultValue="">
              <option value="" disabled>{t.users.grant.choose}</option>
              {apps.map((a) => <option key={a.slug} value={a.slug}>{a.name}</option>)}
            </Select>
          </div>
          {site.discord && (
            <div className="grid gap-1.5">
              <Label htmlFor="name">{t.users.grant.name}</Label>
              <Input id="name" name="name" placeholder={t.users.grant.namePlaceholder} />
            </div>
          )}
          <Button disabled={pending} className="mt-1">
            {pending ? <Loader2 className="animate-spin" /> : <Plus />} {t.users.grant.submit}
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}

function UserRow({ user, apps, names, passwords, onPassword }: {
  user: User; apps: App[]; names: Record<string, string>; passwords: boolean; onPassword: (t: Temporary) => void;
}) {
  const t = useT();
  const { pending, run } = useAction();
  const local = isLocalId(user.discordId);
  const missing = apps.filter((a) => !user.access.includes(a.slug));
  return (
    <li className="flex flex-col gap-3 p-4 sm:flex-row sm:items-center">
      <div className="flex min-w-0 items-center gap-3 sm:w-72">
        <Avatar src={user.avatar} name={user.name} />
        <div className="min-w-0">
          <div className="flex min-w-0 items-center gap-2 font-medium">
            <span className="truncate" title={user.name}>{user.name}</span>
            {!user.active && <Badge variant="danger">{t.users.disabled}</Badge>}
          </div>
          <div className="flex items-center gap-1 truncate font-mono text-xs text-muted-foreground">
            {local ? <><span className="truncate">@{user.username}</span> <CopyButton value={user.username ?? ""} /></> : <>{user.discordId} <CopyButton value={user.discordId} /></>}
          </div>
          <div className="truncate text-xs text-muted-foreground">
            {user.username && !local ? `@${user.username} · ` : ""}
            {user.lastLogin ? t.users.seen(timeAgo(user.lastLogin)) : t.users.neverSeen}
          </div>
          <div className="flex items-center gap-1.5 truncate text-xs text-muted-foreground">
            {user.email ? (
              <>
                <span className="truncate">{user.email}</span>
                {user.emailVerified === false && <Badge variant="warning">{t.users.unverified}</Badge>}
              </>
            ) : !local && (
              <span className="italic">{t.users.noEmail}</span>
            )}
          </div>
          {user.signIn && <SignInBadges signIn={user.signIn} />}
        </div>
      </div>
      <div className="flex flex-1 flex-wrap items-center gap-1.5">
        {user.access.length === 0 && <span className="text-xs text-muted-foreground">{t.users.noAccess}</span>}
        {user.access.map((slug) => (
          <Badge key={slug} variant={slug === "admins" ? "admin" : "default"} className="pr-1">
            {names[slug] ?? slug}
            <button
              type="button"
              disabled={pending}
              aria-label={t.users.remove(slug)}
              className="cursor-pointer rounded-full p-0.5 opacity-60 hover:bg-black/15 hover:opacity-100"
              onClick={() => confirm(t.users.confirmRevoke(names[slug] ?? slug, user.name)) && run(() => revokeAction(user.discordId, slug))}
            >
              <X className="size-3" />
            </button>
          </Badge>
        ))}
        {missing.length > 0 && (
          <Select
            aria-label={t.users.addAccess}
            className="h-6 w-auto rounded-full border-dashed px-2 py-0 text-xs"
            value=""
            disabled={pending}
            onChange={(e) => {
              const fd = new FormData();
              fd.set("discordId", user.discordId);
              fd.set("app", e.target.value);
              run(() => grantAction(null, fd));
            }}
          >
            <option value="">{t.users.addAccessOption}</option>
            {missing.map((a) => <option key={a.slug} value={a.slug}>{a.name}</option>)}
          </Select>
        )}
        {pending && <Loader2 className="size-4 animate-spin text-muted-foreground" />}
      </div>
      <div className="flex gap-0.5 self-end sm:shrink-0 sm:self-auto">
      <a
        href={`/?as=${user.discordId}`}
        title={t.users.viewAs(user.name)}
        aria-label={t.users.viewAs(user.name)}
        className="grid size-8 place-items-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground"
      >
        <Eye className="size-4" />
      </a>
      {passwords && (
        <Button
          variant="ghost" size="icon" className="text-muted-foreground hover:text-foreground" disabled={pending}
          aria-label={t.users.resetPassword} title={t.users.resetPassword}
          onClick={() => confirm(t.users.confirmReset(user.name)) && run(() => userPasswordAction(user.discordId), (r) => {
            if (r.temporaryPassword) onPassword({ name: user.name, username: user.login, password: r.temporaryPassword });
          })}
        >
          <KeyRound />
        </Button>
      )}
      <Button
        variant="ghost" size="icon" className="text-muted-foreground hover:text-foreground" disabled={pending}
        aria-label={user.active ? t.users.disable : t.users.enable} title={user.active ? t.users.disable : t.users.enable}
        onClick={() => (!user.active || confirm(t.users.confirmDisable(user.name))) && run(() => userActiveAction(user.discordId, !user.active))}
      >
        {user.active ? <Ban /> : <UserCheck />}
      </Button>
      <Button
        variant="ghost"
        size="icon"
        className="text-muted-foreground hover:text-destructive"
        aria-label={t.users.deleteAccount} title={t.users.deleteAccount}
        disabled={pending}
        onClick={() => confirm(t.users.confirmDelete(user.name, local ? `@${user.username}` : user.discordId)) && run(() => deleteUserAction(user.discordId))}
      >
        <Trash2 />
      </Button>
      </div>
    </li>
  );
}
