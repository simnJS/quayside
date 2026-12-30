import { useEffect, useRef, useState } from "react";
import { AtSign, Home, MailPlus, Mailbox, Trash2 } from "lucide-react";
import { mailAccessAction, mailAliasAction, mailDeleteAction, type MailboxKind } from "../actions";
import { ask } from "@/components/ask";
import { PageHeader } from "@/components/page-header";
import { useAction } from "@/components/use-action";
import { UserPicker } from "@/components/user-picker";
import { Badge } from "@/components/ui/badge";
import { AddButton, Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Chip, PersonChip } from "@/components/ui/chip";
import { SearchInput } from "@/components/ui/input";
import { MenuItem, MenuSeparator, MoreMenu } from "@/components/ui/menu";
import { EmptyState, Kbd } from "@/components/ui/states";
import { useT } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import { CreateMailboxDialog, KIND_ICON } from "./create-mailbox";

type Person = { discordId: string; name: string; avatar: string | null; home: boolean };
export type Box = {
  id: string; address: string; description: string | null; aliases: string[]; people: Person[]; kind: MailboxKind;
};

/** Below, everything is in sight */
const SEARCH_FROM = 10;

export function MailPanel({ boxes, domains, homes }: { boxes: Box[]; domains: string[]; homes: Record<string, string> }) {
  const t = useT().mailAdmin;
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  // Boîte tout juste créée, mise en avant quelques secondes dans la liste une fois le formulaire fermé
  const [created, setCreated] = useState<string | null>(null);
  const [fresh, setFresh] = useState<string | null>(null);
  useEffect(() => {
    if (!fresh) return;
    const timer = setTimeout(() => setFresh(null), 4000);
    return () => clearTimeout(timer);
  }, [fresh]);

  // « N » ouvre le formulaire (hors champ de saisie, sans modificateur)
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement;
      if (open || e.ctrlKey || e.metaKey || e.altKey || target.closest("input,textarea,select,[contenteditable=true],[role=dialog],[role=menu],[role=listbox]")) return;
      if (e.key === "n" || e.key === "N") {
        e.preventDefault();
        setOpen(true);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open]);

  const s = q.trim().toLowerCase();
  const shown = boxes.filter((b) => !s || [b.address, b.description ?? "", ...b.aliases, ...b.people.map((p) => p.name)].some((x) => x.toLowerCase().includes(s)));
  const create = <Button onClick={() => setOpen(true)}><MailPlus /> {t.create.open} <Kbd className="-mr-1 border-primary-foreground/40 bg-transparent text-primary-foreground pointer-coarse:hidden">N</Kbd></Button>;
  return (
    <>
      <PageHeader title={t.title} description={t.description} actions={create} />
      {boxes.length >= SEARCH_FROM && <SearchInput value={q} onChange={setQ} placeholder={t.search} className="mb-4 sm:w-72" />}
      <Card>
        {shown.length === 0
          ? <EmptyState icon={Mailbox} title={boxes.length ? t.noMatch : t.empty} hint={!boxes.length && t.emptyHint} />
          : <ul className="divide-y">{shown.map((b) => <BoxRow key={b.id} box={b} fresh={b.address === fresh} />)}</ul>}
      </Card>
      <CreateMailboxDialog
        open={open}
        onClose={() => {
          setOpen(false);
          setFresh(created);
          setCreated(null);
        }}
        onCreated={setCreated}
        domains={domains}
        boxes={boxes}
        homes={homes}
      />
    </>
  );
}

function BoxRow({ box, fresh }: { box: Box; fresh: boolean }) {
  const t = useT().mailAdmin;
  const { pending, run } = useAction();
  const row = useRef<HTMLLIElement>(null);
  useEffect(() => {
    if (fresh) row.current?.scrollIntoView({ block: "center" });
  }, [fresh]);
  const KindIcon = KIND_ICON[box.kind] ?? KIND_ICON.shared;
  const addAlias = async () => {
    const alias = await ask.text({ title: t.addAliasTitle(box.address), label: t.alias, placeholder: t.aliasPlaceholder(box.address.slice(box.address.indexOf("@"))), hint: t.aliasHint, action: t.addAlias });
    if (alias) run(() => mailAliasAction(box.id, alias, "add"));
  };
  const line = "flex min-w-0 flex-wrap items-center gap-1.5";
  const label = "w-14 shrink-0 text-xs text-muted-foreground";
  return (
    <li ref={row} className={cn("grid grid-cols-[minmax(0,1fr)_auto] gap-x-4 gap-y-3 px-4 py-4 transition-colors sm:px-5 xl:grid-cols-[minmax(0,2fr)_minmax(0,3fr)_auto]", fresh && "bg-accent")}>
      <div className="min-w-0">
        <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
          <span className="truncate font-medium" title={box.address}>{box.address}</span>
          <Badge variant="outline" title={t.kinds[box.kind]?.description}><KindIcon /> {t.kinds[box.kind]?.title}</Badge>
        </div>
        {box.description && box.description !== box.address && <div className="mt-0.5 truncate text-muted-foreground">{box.description}</div>}
      </div>
      <div className="grid min-w-0 gap-2 max-xl:order-last max-xl:col-span-2">
        <div className={line}>
          <span className={label}>{t.access}</span>
          {box.people.map((p) => (
            <PersonChip
              key={p.discordId} name={p.name} avatar={p.avatar} id={p.discordId} disabled={pending}
              title={p.home ? t.homeTitle(p.name) : t.sharedTitle(p.name)} removeLabel={t.removeLabel(p.name)}
              onRemove={async () => {
                if (await ask.confirm({ title: t.unassignTitle(p.name, box.address), text: p.home ? t.unassignHome : undefined, action: t.unassign, danger: true })) run(() => mailAccessAction(box.address, "remove", p.discordId));
              }}
            >
              {p.home && <Home className="size-3.5 shrink-0 text-muted-foreground" aria-label={t.homeTitle(p.name)} />}
            </PersonChip>
          ))}
          {box.people.length === 0 && <span className="mr-1 text-warning-text">{t.nobody}</span>}
          <UserPicker disabled={pending} exclude={box.people.map((p) => p.discordId)} onPick={(id) => run(() => mailAccessAction(box.address, "add", id))} />
        </div>
        {box.aliases.length > 0 && <div className={line}>
          <span className={label}>{t.aliases}</span>
          {box.aliases.map((a) => (
            <Chip key={a} disabled={pending} removeLabel={t.removeLabel(a)} onRemove={async () => {
              if (await ask.confirm({ title: t.removeAliasTitle(a), text: t.removeAliasText, action: t.removeAlias, danger: true })) run(() => mailAliasAction(box.id, a, "remove"));
            }}><span className="truncate">{a}</span></Chip>
          ))}
          <AddButton disabled={pending} onClick={addAlias}>{t.addAlias}</AddButton>
        </div>}
      </div>
      <MoreMenu label={t.actionsFor(box.address)} loading={pending} className="-mt-1 -mr-1.5">
        <MenuItem icon={AtSign} onSelect={addAlias}>{t.newAlias}</MenuItem>
        <MenuSeparator />
        <MenuItem icon={Trash2} danger onSelect={async () => {
          if (await ask.confirm({
            title: t.deleteTitle(box.address), text: t.deleteText(box.people.map((p) => p.name)), action: t.deleteBox, danger: true,
            type: { value: box.address, label: t.deleteType },
          })) run(() => mailDeleteAction(box.address));
        }}>{t.deleteBox}</MenuItem>
      </MoreMenu>
    </li>
  );
}
