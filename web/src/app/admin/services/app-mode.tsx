// Mode d'accès d'une app chez le serveur d'identité : privé (comptes autorisés) ou fermé temporairement
// (page « temporairement fermé » pour tout le monde, sauf les admins). Jamais affiché pour l'app du hub :
// le serveur ne la renvoie pas dans la liste des services, et l'action refuse de la fermer.
import { useState } from "react";
import { DoorClosed } from "lucide-react";
import { appModeAction } from "../actions";
import type { ServiceView } from "./services-panel";
import { ask } from "@/components/ask";
import { useAction } from "@/components/use-action";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { Notice } from "@/components/ui/states";
import { Segmented } from "@/components/ui/tabs";
import { useT } from "@/lib/i18n";

type App = ServiceView["apps"][number];

/** Même limite que le serveur d'identité */
const MESSAGE_MAX = 500;

/** `children`: what names the app, on the left of the choice */
export function AppMode({ app, children }: { app: App; children: React.ReactNode }) {
  const t = useT().services.mode;
  const { pending, run } = useAction();
  const [draft, setDraft] = useState(app.closedMessage ?? "");
  const dirty = draft.trim() !== (app.closedMessage ?? "");

  const choose = async (mode: App["mode"]) => {
    if (mode === app.mode) return;
    if (mode === "closed" && !(await ask.confirm({ title: t.closeTitle(app.name), text: t.closeText(app.closedMessage), action: t.close, danger: true }))) return;
    run(() => appModeAction(app.slug, mode));
  };

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
        <div className="flex min-w-0 items-center gap-2">{children}</div>
        <Segmented
          label={t.accessTo(app.name)} value={app.mode} onChange={choose} disabled={pending}
          items={(["private", "closed"] as const).map((m) => ({ value: m, label: t[m], hint: t[`${m}Hint`] }))}
        />
      </div>
      {app.mode === "closed" && (
        <Notice tone="warning" icon={DoorClosed}>
          <p>{t.closedNotice}</p>
          <form
            className="mt-3 flex flex-wrap items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              run(() => appModeAction(app.slug, "closed", draft.trim()));
            }}
          >
            <Field label={t.message} optional className="flex-1 basis-56">
              {(id) => <Input id={id} value={draft} maxLength={MESSAGE_MAX} disabled={pending} placeholder={t.placeholder} onChange={(e) => setDraft(e.target.value)} />}
            </Field>
            <Button variant="outline" loading={pending} disabled={!dirty}>{t.save}</Button>
          </form>
        </Notice>
      )}
    </>
  );
}
