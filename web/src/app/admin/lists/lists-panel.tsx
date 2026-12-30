import { useState } from "react";
import { ExternalLink, X } from "lucide-react";
import { envListAction } from "../actions";
import { ask } from "@/components/ask";
import { useAction } from "@/components/use-action";
import { UserPicker } from "@/components/user-picker";
import { Avatar } from "@/components/ui/avatar";
import { Button, buttonVariants, IconButton } from "@/components/ui/button";
import { Section } from "@/components/ui/card";
import { useT } from "@/lib/i18n";

type Entry = { id: string; name: string | null; avatar: string | null };

export type IdList = { id: string; label: string; url: string | null; entries: Entry[] };

export function ListPanel({ list }: { list: IdList }) {
  const t = useT().lists;
  const { pending, run } = useAction();
  const [person, setPerson] = useState("");
  return (
    <Section
      title={list.label} description={t.count(list.entries.length)}
      actions={list.url && <a href={list.url} target="_blank" rel="noreferrer" className={buttonVariants({ variant: "outline", size: "sm" })}>{t.open} <ExternalLink /></a>}
    >
      <ul className="divide-y border-t">
        {list.entries.map((a) => (
          <li key={a.id} className="flex min-h-14 items-center gap-3 px-4 py-2 sm:px-5">
            <Avatar src={a.avatar} name={a.name ?? "?"} id={a.id} />
            <div className="min-w-0 flex-1">
              <div className="truncate font-medium">{a.name ?? <span className="font-normal text-muted-foreground">{t.noHubAccount}</span>}</div>
              <div className="font-mono text-xs break-all text-muted-foreground">{a.id}</div>
            </div>
            <IconButton
              label={t.remove(a.name ?? a.id)} disabled={pending}
              onClick={async () => {
                if (await ask.confirm({ title: t.removeTitle(a.name ?? a.id, list.label), text: t.restarts, action: t.removeAction, danger: true })) run(() => envListAction(list.id, "remove", a.id));
              }}
            >
              <X />
            </IconButton>
          </li>
        ))}
        {list.entries.length === 0 && <li className="px-4 py-6 text-center text-muted-foreground">{t.empty}</li>}
      </ul>
      <form
        className="flex gap-2 border-t bg-muted/40 px-4 py-3 sm:px-5"
        onSubmit={(e) => { e.preventDefault(); run(() => envListAction(list.id, "add", person), (r) => r.ok && setPerson("")); }}
      >
        <div className="min-w-0 flex-1 sm:max-w-xs"><UserPicker value={person} onPick={setPerson} raw discordIds exclude={list.entries.map((e) => e.id)} label={t.pickUser} /></div>
        <Button loading={pending} disabled={!person}>{t.add}</Button>
      </form>
    </Section>
  );
}
