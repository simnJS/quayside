// Mode d'accès d'une app chez le serveur d'identité : privé (comptes autorisés) ou fermé temporairement
// (page « temporairement fermé » pour tout le monde, sauf les admins). Jamais affiché pour l'app du hub :
// le serveur ne la renvoie pas dans la liste des services, et l'action refuse de la fermer.
import { useState } from "react";
import { DoorClosed, Loader2, Save, UserCheck } from "lucide-react";
import { appModeAction } from "../actions";
import type { ServiceView } from "./services-panel";
import { useAction } from "@/components/use-action";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { useT } from "@/lib/i18n";
import { cn } from "@/lib/utils";

type App = ServiceView["apps"][number];

const MODES = [
  { key: "private", icon: UserCheck },
  { key: "closed", icon: DoorClosed },
] as const;

/** Même limite que le serveur d'identité */
const MESSAGE_MAX = 500;

export function AppMode({ app }: { app: App }) {
  const t = useT().services.mode;
  const { pending, run } = useAction();
  const [draft, setDraft] = useState(app.closedMessage ?? "");
  const closed = app.mode === "closed";
  const dirty = draft.trim() !== (app.closedMessage ?? "");

  const choose = (mode: App["mode"]) => {
    if (mode === app.mode) return;
    if (mode === "closed") {
      if (!confirm(t.confirmClose(app.name, app.closedMessage))) return;
    }
    run(() => appModeAction(app.slug, mode));
  };

  return (
    <div className={cn("mb-3", closed && "rounded-lg border border-warning/40 bg-warning/5 p-3")}>
      <div className="flex flex-wrap items-center gap-2">
        {closed ? (
          <Badge variant="warning"><DoorClosed className="size-3" /> {t.closed}</Badge>
        ) : (
          <span className="text-xs text-muted-foreground">{t.access}</span>
        )}
        {pending && <Loader2 className="size-4 animate-spin text-muted-foreground" />}
        <div role="radiogroup" aria-label={t.accessTo(app.name)} className="ml-auto flex rounded-lg border bg-card p-0.5">
          {MODES.map((m) => {
            const on = app.mode === m.key;
            return (
              <button
                key={m.key} type="button" role="radio" aria-checked={on} title={t[`${m.key}Hint`]} disabled={pending}
                onClick={() => choose(m.key)}
                className={cn(
                  "flex cursor-pointer items-center gap-1.5 rounded-md px-3 py-1 text-xs transition disabled:cursor-default disabled:opacity-60",
                  on ? (m.key === "closed" ? "bg-warning/20 font-medium" : "bg-muted font-medium") : "text-muted-foreground hover:text-foreground",
                )}
              >
                <m.icon className="size-3.5" /> {t[m.key]}
              </button>
            );
          })}
        </div>
      </div>
      {closed && (
        <form
          className="mt-3 grid gap-1.5"
          onSubmit={(e) => {
            e.preventDefault();
            run(() => appModeAction(app.slug, "closed", draft.trim()));
          }}
        >
          <p className="text-xs text-muted-foreground">{t.closedNotice}</p>
          <Label htmlFor={`closed-message-${app.slug}`}>{t.message}</Label>
          <div className="flex gap-2">
            <Input
              id={`closed-message-${app.slug}`} value={draft} maxLength={MESSAGE_MAX} disabled={pending}
              placeholder={t.placeholder} onChange={(e) => setDraft(e.target.value)}
            />
            <Button size="sm" variant="outline" className="h-9" disabled={pending || !dirty}><Save /> {t.save}</Button>
          </div>
        </form>
      )}
    </div>
  );
}
