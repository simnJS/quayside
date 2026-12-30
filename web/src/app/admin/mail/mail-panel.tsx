import { useEffect, useRef, useState } from "react";
import { Home, Loader2, MailPlus, Trash2, X } from "lucide-react";
import { toast } from "sonner";
import { mailAccessAction, mailAliasAction, mailDeleteAction, type MailboxKind } from "../actions";
import { useAction } from "@/components/use-action";
import { Avatar } from "@/components/ui/avatar";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { UserPicker } from "@/components/user-picker";
import { useT } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import { CreateMailboxDialog, KIND_ICON, Kbd } from "./create-mailbox";

type Person = { discordId: string; name: string; avatar: string | null; home: boolean };
export type Box = {
  id: string; address: string; description: string | null; aliases: string[]; people: Person[]; kind: MailboxKind;
};

export function MailPanel({ boxes, domains, homes }: { boxes: Box[]; domains: string[]; homes: Record<string, string> }) {
  const t = useT();
  const [open, setOpen] = useState(false);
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
      if (open || e.ctrlKey || e.metaKey || e.altKey || target.closest("input,textarea,select,[contenteditable=true],[role=dialog]")) return;
      if (e.key === "n" || e.key === "N") {
        e.preventDefault();
        setOpen(true);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open]);

  return (
    <>
      <Card>
        <CardHeader className="flex-row flex-wrap items-start gap-3">
          <div className="grid min-w-0 flex-1 gap-1">
            <CardTitle>{t.mailAdmin.title}</CardTitle>
            <CardDescription>{t.mailAdmin.description}</CardDescription>
            <p className="text-xs text-muted-foreground">{t.mailAdmin.count(boxes.length, domains.length)}</p>
          </div>
          <Button onClick={() => setOpen(true)} title={t.mailAdmin.create.shortcut} className="max-sm:w-full">
            <MailPlus /> {t.mailAdmin.create.open}
            <Kbd className="ml-1 border-primary-foreground/30 bg-primary-foreground/15 text-primary-foreground max-sm:hidden">N</Kbd>
          </Button>
        </CardHeader>
        <CardContent className="p-0">
          <ul className="divide-y border-t">
            {boxes.map((b) => <BoxRow key={b.id} box={b} fresh={b.address === fresh} />)}
          </ul>
        </CardContent>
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
  const t = useT();
  const { pending, run } = useAction();
  const [alias, setAlias] = useState("");
  const row = useRef<HTMLLIElement>(null);
  useEffect(() => {
    if (fresh) row.current?.scrollIntoView({ block: "center", behavior: "smooth" });
  }, [fresh]);
  const KindIcon = KIND_ICON[box.kind] ?? KIND_ICON.shared;
  return (
    <li
      ref={row}
      className={cn(
        "grid min-w-0 gap-2.5 p-4 transition-colors duration-1000 [&>*]:min-w-0",
        fresh && "bg-primary/[0.08] duration-200",
      )}
    >
      <div className="flex items-start gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex min-w-0 items-center gap-2">
            <span className="truncate font-medium" title={box.address}>{box.address}</span>
            <Badge variant="outline" className="shrink-0 gap-1 px-1.5 py-0 text-[11px]" title={t.mailAdmin.kinds[box.kind]?.description}>
              <KindIcon className="size-3" /> {t.mailAdmin.kinds[box.kind]?.title}
            </Badge>
          </div>
          {box.description && box.description !== box.address && (
            <div className="truncate text-xs text-muted-foreground">{box.description}</div>
          )}
        </div>
        <Button
          variant="ghost" size="icon" disabled={pending}
          className="text-muted-foreground hover:text-destructive"
          aria-label={t.mailAdmin.deleteLabel(box.address)} title={t.mailAdmin.deleteBox}
          onClick={() => {
            const typed = prompt(t.mailAdmin.deletePrompt(box.address, box.people.map((p) => p.name)));
            if (typed?.trim().toLowerCase() === box.address) run(() => mailDeleteAction(box.address));
            else if (typed !== null) toast.error(t.mailAdmin.addressMismatch);
          }}
        >
          <Trash2 />
        </Button>
      </div>
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="text-xs text-muted-foreground">{t.mailAdmin.access}</span>
        {box.people.map((p) => (
          <span
            key={p.discordId}
            className="flex items-center gap-1.5 rounded-full border bg-background/50 py-0.5 pr-1 pl-0.5 text-xs"
            title={p.home ? t.mailAdmin.homeTitle(p.name) : t.mailAdmin.sharedTitle(p.name)}
          >
            <Avatar src={p.avatar} name={p.name} className="size-5" />
            {p.name}
            {p.home && <Home className="size-3 text-muted-foreground" />}
            <button
              type="button" disabled={pending} aria-label={t.mailAdmin.removeLabel(p.name)}
              className="cursor-pointer rounded-full p-0.5 text-muted-foreground hover:text-destructive"
              onClick={() => confirm(t.mailAdmin.confirmUnassign(box.address, p.name)) &&
                run(() => mailAccessAction(box.address, "remove", p.discordId))}
            >
              <X className="size-3" />
            </button>
          </span>
        ))}
        {box.people.length === 0 && <span className="text-xs text-warning">{t.mailAdmin.nobody}</span>}
        <UserPicker
          className="w-44"
          exclude={box.people.map((p) => p.discordId)}
          onPick={(id) => run(() => mailAccessAction(box.address, "add", id))}
        />
        {pending && <Loader2 className="size-4 animate-spin text-muted-foreground" />}
      </div>
      <div className="flex flex-wrap items-center gap-1.5">
        {box.aliases.map((a) => (
          <Badge key={a} variant="outline" className="pr-1">
            {a}
            <button
              type="button" aria-label={t.mailAdmin.removeLabel(a)} disabled={pending}
              className="cursor-pointer rounded-full p-0.5 opacity-60 hover:opacity-100"
              onClick={() => confirm(t.mailAdmin.confirmRemoveAlias(a)) && run(() => mailAliasAction(box.id, a, "remove"))}
            >
              <X className="size-3" />
            </button>
          </Badge>
        ))}
        <form
          className="flex items-center gap-1"
          onSubmit={(e) => {
            e.preventDefault();
            run(() => mailAliasAction(box.id, alias, "add"), (r) => r.ok && setAlias(""));
          }}
        >
          <Input value={alias} onChange={(e) => setAlias(e.target.value)} placeholder={t.mailAdmin.addAlias} className="h-6 w-36 rounded-full px-2 text-xs" />
        </form>
      </div>
    </li>
  );
}
