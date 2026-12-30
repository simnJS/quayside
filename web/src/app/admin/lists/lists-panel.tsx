import { useState } from "react";
import { ExternalLink, Loader2, Plus, X } from "lucide-react";
import { envListAction } from "../actions";
import { useAction } from "@/components/use-action";
import { Avatar } from "@/components/ui/avatar";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { UserPicker } from "@/components/user-picker";
import { useT } from "@/lib/i18n";

type Entry = { id: string; name: string | null; avatar: string | null };

export type IdList = { id: string; label: string; url: string | null; entries: Entry[] };

export function ListPanel({ list }: { list: IdList }) {
  const t = useT();
  const { pending, run } = useAction();
  // Remounted after an addition: the picker starts empty again
  const [round, setRound] = useState(0);
  return (
    <Card className="max-w-2xl">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          {list.label}
          {list.url && (
            <a href={list.url} target="_blank" rel="noreferrer" aria-label={t.lists.open(list.label)} className="text-muted-foreground hover:text-foreground">
              <ExternalLink className="size-4" />
            </a>
          )}
        </CardTitle>
        <CardDescription>{t.lists.description}</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4">
        <form
          className="flex gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            const id = String(new FormData(e.currentTarget).get("discordId") ?? "");
            run(() => envListAction(list.id, "add", id), (r) => r.ok && setRound((n) => n + 1));
          }}
        >
          <UserPicker key={round} name="discordId" size="md" raw discordIds className="flex-1" placeholder={t.lists.pickUser} />
          <Button disabled={pending}>{pending ? <Loader2 className="animate-spin" /> : <Plus />} {t.lists.add}</Button>
        </form>
        <ul className="divide-y rounded-lg border">
          {list.entries.map((a) => (
            <li key={a.id} className="flex items-center gap-3 p-3">
              <Avatar src={a.avatar} name={a.name ?? "?"} className="size-8" />
              <div className="min-w-0 flex-1">
                <div className="truncate text-sm font-medium">{a.name ?? <span className="text-muted-foreground">{t.lists.noHubAccount}</span>}</div>
                <div className="font-mono text-xs break-all text-muted-foreground">{a.id}</div>
              </div>
              <Button
                variant="ghost" size="icon" disabled={pending} aria-label={t.lists.remove}
                className="text-muted-foreground hover:text-destructive"
                onClick={() => {
                  if (confirm(t.lists.confirmRemove(a.name ?? a.id, list.label))) run(() => envListAction(list.id, "remove", a.id));
                }}
              >
                {pending ? <Loader2 className="animate-spin" /> : <X />}
              </Button>
            </li>
          ))}
          {list.entries.length === 0 && <li className="p-6 text-center text-sm text-muted-foreground">{t.lists.empty}</li>}
        </ul>
      </CardContent>
    </Card>
  );
}
