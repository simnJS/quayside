// Questions asked before an action (`await ask.confirm(…)`, `await ask.text(…)`): the hub's own dialogs in place of the
// browser's confirm() and prompt(). `<AskHost />` shows them, once, at the root of the application.
import { useEffect, useRef, useState } from "react";
import { useT } from "@/lib/i18n";
import { Button } from "./ui/button";
import { Dialog } from "./ui/dialog";
import { Field, Input } from "./ui/input";

type Common = {
  title: string;
  /** What will happen, in one or two sentences; line breaks are kept */
  text?: string;
  /** Label of the button: the verb of the action */
  action: string;
  danger?: boolean;
};
type Confirm = Common & {
  /** To be typed again before something that cannot be undone */
  type?: { value: string; label: string };
};
type Text = Common & { label: string; value?: string; placeholder?: string; hint?: string; maxLength?: number };
type Request = { id: number; ask: Confirm | Text; done: (v: string | null) => void };

let show: ((r: Request) => void) | null = null;
let ids = 0;
const open = (ask: Confirm | Text) => new Promise<string | null>((done) => (show ? show({ id: ++ids, ask, done }) : done(null)));

export const ask = {
  confirm: async (c: Confirm) => (await open(c)) !== null,
  /** The text typed, trimmed; null when cancelled, empty or unchanged */
  text: async (t: Text) => {
    const v = (await open(t))?.trim();
    return v && v !== t.value ? v : null;
  },
};

export function AskHost() {
  const [request, setRequest] = useState<Request | null>(null);
  const [visible, setVisible] = useState(false);
  useEffect(() => {
    show = (r) => {
      setRequest((old) => (old?.done(null), r));
      setVisible(true);
    };
    return () => void (show = null);
  }, []);
  if (!request) return null;
  return (
    <AskDialog
      key={request.id} ask={request.ask} open={visible}
      onDone={(v) => {
        setVisible(false);
        request.done(v);
      }}
    />
  );
}

function AskDialog({ ask: a, open, onDone }: { ask: Confirm | Text; open: boolean; onDone: (v: string | null) => void }) {
  const t = useT();
  const text = "label" in a ? a : null;
  const typed = "type" in a ? a.type : undefined;
  const [value, setValue] = useState(text?.value ?? "");
  const input = useRef<HTMLInputElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  const ready = text ? value.trim() !== "" : !typed || value.trim().toLowerCase() === typed.value.toLowerCase();
  const field = text ?? typed;
  return (
    <Dialog
      open={open} onClose={() => onDone(null)} title={a.title} description={a.text} size="sm"
      onOpenAutoFocus={(e) => {
        e.preventDefault();
        // Something destructive is never one key away
        if (input.current) input.current.select();
        else if (a.danger) cancel.current?.focus();
        else document.getElementById("ask-action")?.focus();
      }}
      footer={
        <>
          <Button ref={cancel} variant="outline" onClick={() => onDone(null)}>{t.common.cancel}</Button>
          <Button id="ask-action" type={field ? "submit" : "button"} form="ask-form" variant={a.danger ? "destructive" : "default"} disabled={!ready} onClick={field ? undefined : () => onDone("")}>
            {a.action}
          </Button>
        </>
      }
    >
      {field && (
        <form id="ask-form" onSubmit={(e) => { e.preventDefault(); if (ready) onDone(value); }}>
          <Field label={field.label} hint={text?.hint}>
            {(id, help) => (
              <Input
                id={id} ref={input} aria-describedby={help} value={value} onChange={(e) => setValue(e.target.value)} autoComplete="off" spellCheck={false}
                placeholder={text?.placeholder ?? typed?.value} maxLength={text?.maxLength}
              />
            )}
          </Field>
        </form>
      )}
    </Dialog>
  );
}
