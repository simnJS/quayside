import { useMemo, useState } from "react";
import { Ban, Copy, Eye, KeyRound, Plus, ShieldCheck, Trash2, UserCheck, UserPlus, Users } from "lucide-react";
import { toast } from "sonner";
import { grantAction, revokeAction, deleteUserAction, userActiveAction, userCreateAction, userPasswordAction, type ActionResult } from "../actions";
import { ask } from "@/components/ask";
import { CopyButton } from "@/components/copy-button";
import { PageHeader } from "@/components/page-header";
import { useAction } from "@/components/use-action";
import { UserPicker } from "@/components/user-picker";
import { Avatar } from "@/components/ui/avatar";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Dialog } from "@/components/ui/dialog";
import { Checkbox, Field, Input, SearchInput } from "@/components/ui/input";
import { MenuItem, MenuSeparator, MoreMenu } from "@/components/ui/menu";
import { Select } from "@/components/ui/select";
import { EmptyState } from "@/components/ui/states";
import { Table, Td, Th, Tr } from "@/components/ui/table";
import { messages, timeAgo, useT } from "@/lib/i18n";
import { site } from "@/lib/site";
import { ADMINS, isLocalId, type SignIn } from "@/lib/types";
import { cn } from "@/lib/utils";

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

const grant = (discordId: string, app: string, name = "") => {
  const fd = new FormData();
  fd.set("discordId", discordId);
  fd.set("app", app);
  if (name) fd.set("name", name);
  return grantAction(null, fd);
};

/** `passwords` : le serveur d'identité a des comptes locaux */
export function UsersPanel({ users, apps, passwords }: { users: User[]; apps: App[]; passwords: boolean }) {
  const m = useT();
  const t = m.users;
  const [q, setQ] = useState("");
  const [dialog, setDialog] = useState<"create" | "grant" | null>(null);
  const [temporary, setTemporary] = useState<Temporary | null>(null);
  // The hub's own sections are not in the list of services
  const names: Record<string, string> = { mail: m.header.mail, cdn: m.header.files, ...Object.fromEntries(apps.map((a) => [a.slug, a.name])) };
  const shown = useMemo(() => {
    const s = q.trim().toLowerCase();
    return users.filter((u) => !s || [u.name, u.username, u.discordId, u.mailbox, u.email, ...u.access.flatMap((a) => [a, names[a]])].some((x) => x?.toLowerCase().includes(s)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [users, q]);

  return (
    <>
      <PageHeader
        title={t.title} description={t.description}
        actions={
          <>
            {(site.discord || !passwords) && <Button variant={passwords ? "outline" : "default"} onClick={() => setDialog("grant")}><UserPlus /> {site.discord ? t.grant.openDiscord : t.grant.submit}</Button>}
            {passwords && <Button onClick={() => setDialog("create")}><Plus /> {t.create.title}</Button>}
          </>
        }
      />
      <Card className="overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3 sm:px-5">
          <SearchInput value={q} onChange={setQ} placeholder={t.search} className="w-full sm:w-72" />
          <span className="text-muted-foreground tabular-nums">{t.count(shown.length)}</span>
        </div>
        {shown.length === 0 ? <EmptyState icon={Users} title={t.empty} /> : (
          <Table>
            <thead>
              <tr>
                <Th>{t.columns.user}</Th>
                <Th className="hidden md:table-cell">{t.columns.access}</Th>
                <Th className="hidden xl:table-cell">{t.columns.signIn}</Th>
                <Th className="hidden md:table-cell">{t.columns.seen}</Th>
                <Th><span className="sr-only">{t.columns.actions}</span></Th>
              </tr>
            </thead>
            <tbody>
              {shown.map((u) => <UserRow key={u.discordId} user={u} apps={apps} names={names} passwords={passwords} onPassword={setTemporary} />)}
            </tbody>
          </Table>
        )}
      </Card>
      {dialog === "create" && <CreateDialog apps={apps} onClose={() => setDialog(null)} onCreated={setTemporary} />}
      {dialog === "grant" && <GrantDialog apps={apps} onClose={() => setDialog(null)} />}
      {temporary && <TemporaryDialog {...temporary} onClose={() => setTemporary(null)} />}
    </>
  );
}

function UserRow({ user, apps, names, passwords, onPassword }: {
  user: User; apps: App[]; names: Record<string, string>; passwords: boolean; onPassword: (t: Temporary) => void;
}) {
  const t = useT().users;
  const { pending, run } = useAction();
  const [editing, setEditing] = useState(false);
  const local = isLocalId(user.discordId);
  const access = <Access slugs={user.access} names={names} />;
  const seen = user.lastLogin ? timeAgo(user.lastLogin) : t.neverSeen;
  return (
    <Tr>
      <Td className={cn(!user.active && "opacity-60")}>
        <div className="flex min-w-0 items-center gap-3">
          <Avatar src={user.avatar} name={user.name} id={user.discordId} className="size-9 max-md:self-start" />
          <div className="grid min-w-0 gap-0.5">
            <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
              <span className="truncate font-medium" title={user.name}>{user.name}</span>
              {!user.active && <Badge variant="danger">{t.disabled}</Badge>}
              {user.signIn && <SignInProblem signIn={user.signIn} />}
            </div>
            <span className="truncate text-xs text-muted-foreground">{user.username ? `@${user.username}` : user.discordId}</span>
            {!local && (
              <span className="flex min-w-0 items-center gap-1.5 text-xs text-muted-foreground">
                <span className="truncate">{user.email ?? t.noEmail}</span>
                {user.email && !user.emailVerified && <Badge variant="warning">{t.unverified}</Badge>}
              </span>
            )}
            <div className="mt-1 md:hidden">{access}</div>
          </div>
        </div>
      </Td>
      <Td className="hidden md:table-cell">{access}</Td>
      <Td className="hidden whitespace-nowrap text-muted-foreground xl:table-cell">{user.signIn && <SignInWays signIn={user.signIn} />}</Td>
      <Td className="hidden whitespace-nowrap text-muted-foreground md:table-cell">{seen}</Td>
      <Td className="w-px text-right max-md:align-top">
        <MoreMenu label={t.actionsFor(user.name)} loading={pending}>
          <MenuItem icon={ShieldCheck} onSelect={() => setEditing(true)}>{t.editAccess}</MenuItem>
          <MenuItem asChild><a href={`/?as=${encodeURIComponent(user.discordId)}`}><Eye /> {t.viewAs}</a></MenuItem>
          <MenuItem icon={Copy} onSelect={() => void navigator.clipboard.writeText(local ? user.username ?? "" : user.discordId).then(() => toast.success(messages().common.copied))}>
            {local ? t.copyUsername : t.copyDiscordId}
          </MenuItem>
          {passwords && (
            <MenuItem icon={KeyRound} onSelect={async () => {
              if (!(await ask.confirm({ title: t.resetTitle(user.name), text: t.resetText, action: t.resetPassword }))) return;
              run(() => userPasswordAction(user.discordId), (r) => {
                if (r.temporaryPassword) onPassword({ name: user.name, username: user.login, password: r.temporaryPassword });
              });
            }}>{t.resetPassword}</MenuItem>
          )}
          <MenuSeparator />
          <MenuItem icon={user.active ? Ban : UserCheck} onSelect={async () => {
            if (user.active && !(await ask.confirm({ title: t.disableTitle(user.name), text: t.disableText, action: t.disable, danger: true }))) return;
            run(() => userActiveAction(user.discordId, !user.active));
          }}>{user.active ? t.disable : t.enable}</MenuItem>
          <MenuItem icon={Trash2} danger onSelect={async () => {
            if (await ask.confirm({ title: t.deleteTitle(user.name), text: t.deleteText(local ? `@${user.username}` : user.discordId), action: t.deleteAccount, danger: true })) run(() => deleteUserAction(user.discordId));
          }}>{t.deleteAccount}</MenuItem>
        </MoreMenu>
        {editing && <AccessDialog user={user} apps={apps} onClose={() => setEditing(false)} />}
      </Td>
    </Tr>
  );
}

/** Accesses of an account; "Admin" first, since it includes all the others */
function Access({ slugs, names }: { slugs: string[]; names: Record<string, string> }) {
  const t = useT().users;
  if (slugs.length === 0) return <span className="text-muted-foreground">{t.noAccess}</span>;
  const MAX = 4;
  const sorted = [...slugs].sort((a, b) => Number(b === ADMINS) - Number(a === ADMINS));
  const more = sorted.slice(MAX).map((s) => names[s] ?? s);
  return (
    <div className="flex flex-wrap gap-1">
      {sorted.slice(0, MAX).map((s) => <Badge key={s} variant={s === ADMINS ? "accent" : "default"}>{names[s] ?? s}</Badge>)}
      {more.length > 0 && <Badge variant="outline" title={more.join(", ")}>+{more.length}</Badge>}
    </div>
  );
}

function SignInWays({ signIn }: { signIn: SignIn }) {
  const t = useT().users.signIn;
  return <>{[signIn.password && t.password, signIn.discord && site.discord && t.discord].filter(Boolean).join(", ")}</>;
}

/** What an admin has to know about the way someone signs in; nothing when all is well */
function SignInProblem({ signIn }: { signIn: SignIn }) {
  const t = useT().users.signIn;
  if (signIn.password && signIn.passwordChangeRequired) return <Badge variant="warning" title={t.temporaryHint}>{t.temporary}</Badge>;
  if (!signIn.password && !(signIn.discord && site.discord)) return <Badge variant="danger">{t.none}</Badge>;
  return null;
}

/** Services someone can open, as a list to tick */
function AccessList({ apps, value, onChange }: { apps: App[]; value: string[]; onChange: (v: string[]) => void }) {
  const sorted = [...apps].sort((a, b) => Number(b.slug === ADMINS) - Number(a.slug === ADMINS));
  return (
    <div className="grid max-h-72 overflow-y-auto rounded-md border">
      {sorted.map((a) => {
        const on = value.includes(a.slug);
        return (
          <label key={a.slug} className="flex min-h-10 items-center gap-3 border-b px-3 py-2 last:border-b-0 hover:bg-muted/50 has-focus-visible:bg-muted/50">
            <Checkbox checked={on} onChange={() => onChange(on ? value.filter((s) => s !== a.slug) : [...value, a.slug])} />
            <span className="min-w-0 truncate">{a.name}</span>
          </label>
        );
      })}
    </div>
  );
}

function AccessDialog({ user, apps, onClose }: { user: User; apps: App[]; onClose: () => void }) {
  const m = useT();
  const t = m.users;
  const { pending, run } = useAction();
  const [value, setValue] = useState(user.access);
  const added = value.filter((s) => !user.access.includes(s));
  const removed = user.access.filter((s) => !value.includes(s));
  const save = async (): Promise<ActionResult> => {
    // One call per change; the first refusal stops there and is what the toast says
    for (const s of removed) {
      const r = await revokeAction(user.discordId, s);
      if (!r.ok) return r;
    }
    for (const s of added) {
      const r = await grant(user.discordId, s);
      if (!r.ok) return r;
    }
    return { ok: true, message: messages().users.accessSaved(user.name) };
  };
  return (
    <Dialog
      open onClose={onClose} title={t.accessOf(user.name)} description={t.accessHint} size="sm"
      footer={
        <>
          <Button variant="outline" onClick={onClose}>{m.common.cancel}</Button>
          <Button loading={pending} disabled={added.length + removed.length === 0} onClick={() => run(save, (r) => r.ok && onClose())}>{m.common.save}</Button>
        </>
      }
    >
      <AccessList apps={apps} value={value} onChange={setValue} />
    </Dialog>
  );
}

function CreateDialog({ apps, onClose, onCreated }: { apps: App[]; onClose: () => void; onCreated: (t: Temporary) => void }) {
  const m = useT();
  const c = m.users.create;
  const { pending, run } = useAction();
  const [username, setUsername] = useState("");
  const [name, setName] = useState("");
  const [access, setAccess] = useState<string[]>([]);
  return (
    <Dialog
      open onClose={onClose} title={c.title} description={c.hint}
      footer={
        <>
          <Button variant="outline" onClick={onClose}>{m.common.cancel}</Button>
          <Button form="create-account" loading={pending}>{c.submit}</Button>
        </>
      }
    >
      <form
        id="create-account" className="grid gap-4"
        onSubmit={(e) => {
          e.preventDefault();
          run(() => userCreateAction({ username, name, apps: access }), (r) => {
            if (!r.ok) return;
            onClose();
            if (r.temporaryPassword) onCreated({ name: name.trim() || username, username, password: r.temporaryPassword });
          });
        }}
      >
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label={c.username} hint={c.usernameRule}>
            {(id, help) => (
              <Input
                id={id} aria-describedby={help} value={username} onChange={(e) => setUsername(e.target.value.trim().toLowerCase())} required
                minLength={2} maxLength={32} pattern="[a-z0-9][a-z0-9._\-]*" title={c.usernameRule} autoComplete="off" autoCapitalize="none" spellCheck={false}
              />
            )}
          </Field>
          <Field label={c.name} optional>
            {(id) => <Input id={id} value={name} onChange={(e) => setName(e.target.value)} maxLength={100} autoComplete="off" />}
          </Field>
        </div>
        <fieldset className="min-w-0">
          <legend className="mb-1.5 font-medium">{c.services}<span className="font-normal text-muted-foreground"> ({m.common.optional})</span></legend>
          <AccessList apps={apps} value={access} onChange={setAccess} />
        </fieldset>
      </form>
    </Dialog>
  );
}

function GrantDialog({ apps, onClose }: { apps: App[]; onClose: () => void }) {
  const m = useT();
  const t = m.users.grant;
  const { pending, run } = useAction();
  const [person, setPerson] = useState("");
  const [app, setApp] = useState("");
  const [name, setName] = useState("");
  return (
    <Dialog
      open onClose={onClose} title={site.discord ? t.openDiscord : t.title} description={site.discord ? t.hintDiscord : t.hint}
      footer={
        <>
          <Button variant="outline" onClick={onClose}>{m.common.cancel}</Button>
          <Button form="grant" loading={pending} disabled={!person || !app}>{t.submit}</Button>
        </>
      }
    >
      <form id="grant" className="grid gap-4" onSubmit={(e) => { e.preventDefault(); run(() => grant(person, app, name.trim()), (r) => r.ok && onClose()); }}>
        <Field label={t.user}>{(id) => <UserPicker id={id} value={person} onPick={setPerson} label={site.discord ? t.userPlaceholderDiscord : undefined} />}</Field>
        <Field label={t.service}>
          {(id) => <Select id={id} value={app} onChange={setApp} placeholder={t.choose} options={apps.map((a) => ({ value: a.slug, label: a.name }))} />}
        </Field>
        {site.discord && (
          <Field label={t.name} optional hint={t.nameHint}>
            {(id, help) => <Input id={id} aria-describedby={help} value={name} onChange={(e) => setName(e.target.value)} />}
          </Field>
        )}
      </form>
    </Dialog>
  );
}

function TemporaryDialog({ name, username, password, onClose }: Temporary & { onClose: () => void }) {
  const t = useT().users.temporary;
  const rows = [[t.site, location.origin], [t.username, username], [t.password, password]];
  // Locked: a click beside it must not lose a password that cannot be shown again
  return (
    <Dialog
      open locked onClose={onClose} title={t.title(name)} description={t.hint}
      footer={
        <>
          <Button variant="outline" onClick={() => void navigator.clipboard.writeText(rows.map((r) => r.join(": ")).join("\n")).then(() => toast.success(messages().common.copied))}><Copy /> {t.copyAll}</Button>
          <Button onClick={onClose}>{t.done}</Button>
        </>
      }
    >
      <dl className="divide-y rounded-md border">
        {rows.map(([label, value]) => (
          <div key={label} className="flex min-h-11 items-center gap-3 py-1 pr-1.5 pl-3">
            <dt className="w-24 shrink-0 text-muted-foreground">{label}</dt>
            <dd className="min-w-0 flex-1 font-mono break-all">{value}</dd>
            <CopyButton value={value} />
          </div>
        ))}
      </dl>
    </Dialog>
  );
}
