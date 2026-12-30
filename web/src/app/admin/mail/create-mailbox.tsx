// Création guidée d'une boîte mail (onglet Mail) : domaine parmi ceux du serveur mail, partie locale avec aperçu,
// disponibilité vérifiée pendant la frappe (adresse et alias), type (perso, d'équipe, partagée) et personnes.
// Le serveur revérifie tout avant d'écrire : ce qui est montré ici n'est qu'une aide.
import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Check, CircleAlert, CircleCheck, CircleX, Inbox, Loader2, Plus, User as UserIcon, UserPlus, Users } from "lucide-react";
import { mailCheckAction, mailCreateAction, type MailCheck, type MailboxKind } from "../actions";
import { useUsers, type PickerUser } from "@/components/user-picker";
import { Avatar } from "@/components/ui/avatar";
import { AddButton, Button } from "@/components/ui/button";
import { Chip, PersonChip } from "@/components/ui/chip";
import { Dialog } from "@/components/ui/dialog";
import { Field, fieldClass, Input, Label, SearchInput } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Kbd, Notice } from "@/components/ui/states";
import { revalidatePage } from "@/lib/api";
import { useT, type Messages } from "@/lib/i18n";
import { site } from "@/lib/site";
import { cn, DISCORD_ID } from "@/lib/utils";

type T = Messages["mailAdmin"];

export const KIND_ICON: Record<MailboxKind, typeof UserIcon> = { personal: UserIcon, team: Users, shared: Inbox };
const KINDS: MailboxKind[] = ["personal", "team", "shared"];
const DOMAIN_KEY = "hub.mail.domain";

const domainOf = (address: string) => address.slice(address.lastIndexOf("@") + 1);

/** Partie locale tapée ou collée : minuscules, sans accents, espaces → points (« Jean Dupont » → jean.dupont) */
function cleanLocal(v: string) {
  return v.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/\s+/g, ".");
}

/** Saisie avec « @ » : partie locale nettoyée, puis le début d'un domaine (complété parmi ceux du serveur) */
function cleanTyped(v: string) {
  const at = v.indexOf("@");
  if (at < 0) return cleanLocal(v);
  return `${cleanLocal(v.slice(0, at))}@${v.slice(at + 1).toLowerCase().replace(/[^a-z0-9.-]/g, "")}`;
}

/** « partie@dom » : partie locale, domaine en cours de frappe (null sans « @ ») et domaines qui commencent ainsi */
function splitTyped(raw: string, domains: string[]) {
  const at = raw.indexOf("@");
  if (at < 0) return { local: raw, typed: null, candidates: [] as string[] };
  const typed = raw.slice(at + 1);
  return { local: raw.slice(0, at), typed, candidates: domains.filter((d) => d.startsWith(typed)) };
}

/** Mêmes règles que le serveur (`is_email`) : `[a-z0-9]` puis `[a-z0-9._+-]`, sans point à la fin ni deux à la suite,
 *  64 caractères au plus */
function localError(local: string, t: T["create"]) {
  if (!local) return null;
  if (local.length > 64) return t.localErrors.long;
  if (!/^[a-z0-9._+-]+$/.test(local)) return t.localErrors.chars;
  if (!/^[a-z0-9]/.test(local)) return t.localErrors.start;
  if (local.includes("..")) return t.localErrors.dots;
  if (local.endsWith(".")) return t.localErrors.end;
  return null;
}


/** « jean.dupont » → « Jean Dupont » (nom affiché proposé) */
function prettyName(local: string) {
  return local.split(/[._+-]+/).filter(Boolean).map((w) => w[0].toUpperCase() + w.slice(1)).join(" ");
}

function remembered() {
  try {
    return localStorage.getItem(DOMAIN_KEY);
  } catch {
    return null;
  }
}

function remember(domain: string) {
  try {
    localStorage.setItem(DOMAIN_KEY, domain);
  } catch {
    // stockage indisponible (navigation privée) : on retombe sur le domaine le plus utilisé
  }
}

/** État d'une adresse pour l'affichage : en cours, bonne, refusée (message), ou non vérifiée (serveur injoignable) */
type Verdict = { state: "checking" } | { state: "ok"; note?: string } | { state: "bad"; message: string } | { state: "unknown" };

/**
 * Disponibilité d'adresses, vérifiée par lots 250 ms après la dernière frappe ; les réponses sont gardées tant que
 * le formulaire est ouvert (`reset` les oublie, après une création).
 */
function useAvailability(addresses: string[]) {
  const [cache, setCache] = useState<Map<string, MailCheck>>(() => new Map());
  const [error, setError] = useState<string | null>(null);
  const key = [...new Set(addresses)].sort().join(" ");
  useEffect(() => {
    const todo = key ? key.split(" ").filter((a) => !cache.has(a)) : [];
    if (!todo.length) return;
    let live = true;
    const timer = setTimeout(async () => {
      try {
        const { results } = await mailCheckAction(todo);
        if (!live) return;
        setError(null);
        // Réponses dans l'ordre des adresses demandées : chacune a son verdict, même si le serveur la réécrit
        setCache((c) => {
          const n = new Map(c);
          todo.forEach((a, i) => n.set(a, results[i] ?? { address: a, status: "invalid" }));
          return n;
        });
      } catch (e) {
        if (live) setError((e as Error).message);
      }
    }, 250);
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [key, cache]);
  const reset = useCallback(() => setCache(new Map()), []);
  return { get: (a: string) => cache.get(a), error, reset };
}

export function CreateMailboxDialog({
  open, onClose, onCreated, domains, boxes, homes,
}: {
  open: boolean;
  onClose: () => void;
  /** Adresse de la boîte créée (mise en avant dans la liste) */
  onCreated: (address: string) => void;
  domains: string[];
  boxes: { address: string }[];
  /** Compte → sa boîte perso */
  homes: Record<string, string>;
}) {
  const m = useT();
  const t = m.mailAdmin;
  const c = t.create;
  const users = useUsers();
  const uid = useId();

  // Domaine proposé : le dernier choisi, sinon celui du hub (hub.example.com → example.com), sinon celui qui a le plus de boîtes
  const preferred = useMemo(() => {
    const saved = remembered();
    if (saved && domains.includes(saved)) return saved;
    const own = domains.find((d) => location.hostname === d || location.hostname.endsWith(`.${d}`));
    if (own) return own;
    const count = (d: string) => boxes.filter((b) => domainOf(b.address) === d).length;
    return [...domains].sort((a, b) => count(b) - count(a))[0] ?? "";
  }, [domains, boxes]);

  const [local, setLocal] = useState("");
  const [domainPick, setDomain] = useState("");
  const [name, setName] = useState("");
  const [kind, setKindState] = useState<MailboxKind>("personal");
  const [people, setPeople] = useState<string[]>([]);
  const [aliases, setAliases] = useState<string[]>([]);
  const [aliasLocal, setAliasLocal] = useState("");
  const [aliasDomainPick, setAliasDomain] = useState("");
  const [query, setQuery] = useState("");
  const [phase, setPhase] = useState<"edit" | "saving" | "done">("edit");
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<{ address: string; message: string } | null>(null);
  // « nom@disc » : le domaine qui commence ainsi est pris dès qu'il est le seul (Tab ou Entrée le valide)
  const typed = splitTyped(local, domains);
  const typedAliasSplit = splitTyped(aliasLocal, domains);
  const chosenDomain = domains.includes(domainPick) ? domainPick : preferred;
  const domain = typed.candidates.length === 1 ? typed.candidates[0] : chosenDomain;
  const chosenAliasDomain = domains.includes(aliasDomainPick) ? aliasDomainPick : domain;
  const aliasDomain = typedAliasSplit.candidates.length === 1 ? typedAliasSplit.candidates[0] : chosenAliasDomain;

  const localInput = useRef<HTMLInputElement>(null);

  // Champ réécrit (majuscule, accent ou espace tapé au milieu du texte) : le curseur est remis à sa place juste après
  // que React a écrit la valeur, avant la frappe suivante
  const caret = useRef<{ el: HTMLInputElement; pos: number } | null>(null);
  useLayoutEffect(() => {
    if (!caret.current) return;
    caret.current.el.setSelectionRange(caret.current.pos, caret.current.pos);
    caret.current = null;
  });
  const keepCaret = (el: HTMLInputElement, raw: string, next: string) => {
    if (raw !== next && el.selectionStart !== null) caret.current = { el, pos: Math.max(0, el.selectionStart - (raw.length - next.length)) };
  };

  const localPart = typed.local;
  const localErr = localError(localPart, c) ?? (typed.typed !== null && !typed.candidates.length ? c.status.unknownDomain : null);
  const address = localPart && !localErr && domain && typed.candidates.length <= 1 ? `${localPart}@${domain}` : "";
  const aliasPart = typedAliasSplit.local;
  const aliasErr = localError(aliasPart, c) ?? (typedAliasSplit.typed !== null && !typedAliasSplit.candidates.length ? c.status.unknownDomain : null);
  const typedAlias = aliasPart && !aliasErr && aliasDomain && typedAliasSplit.candidates.length <= 1 ? `${aliasPart}@${aliasDomain}` : "";
  const suggestions = address ? domains.filter((d) => d !== domain).map((d) => `${localPart}@${d}`).filter((a) => !aliases.includes(a)) : [];
  // Domaine tapé après « @ » : validé (le champ ne garde que la partie locale)
  const commitDomain = () => {
    // Domaine que le serveur ne gère pas : le texte reste, avec son erreur, plutôt qu'un autre domaine en silence
    if (typed.typed === null || !typed.candidates.length) return;
    if (typed.candidates.length === 1) setDomain(typed.candidates[0]);
    setLocal(typed.local);
  };
  const addAlias = () => {
    if (!typedAlias || aliases.includes(typedAlias) || typedAlias === address) return;
    setAliases((a) => [...a, typedAlias]);
    setAliasDomain(aliasDomain);
    setAliasLocal("");
  };
  // Alias envoyés : ceux de la liste, sans l'adresse de la boîte (l'alias en cours de frappe doit être ajouté par Entrée)
  const effAliases = aliases.filter((a) => a !== address);
  const check = useAvailability([address, ...aliases, ...suggestions, typedAlias].filter(Boolean));

  const nameOf = (id: string) => users.find((u) => u.discordId === id)?.name ?? id;
  const verdict = (a: string): Verdict => {
    const r = check.get(a);
    if (!r) return check.error ? { state: "unknown" } : { state: "checking" };
    switch (r.status) {
      case "free":
        return { state: "ok" };
      case "taken":
        return { state: "bad", message: r.via === "box" ? c.status.box : r.via === "alias" ? c.status.alias(r.usedBy) : c.status.plus(r.usedBy) };
      case "linked":
        // Lien resté vers une ancienne boîte de la personne choisie : elle la retrouve
        return a === address && kind === "personal" && people[0] === r.linkedTo.discordId
          ? { state: "ok", note: c.status.linkedMine(r.linkedTo.name) }
          : { state: "bad", message: c.status.linked(r.linkedTo.name) };
      case "unknownDomain":
        return { state: "bad", message: c.status.unknownDomain };
      default:
        return { state: "bad", message: c.status.invalid };
    }
  };

  // Personnes : une boîte perso pour quelqu'un qui n'en a pas ; équipe et partage pour ceux qui en ont une
  const why = (id: string, k: MailboxKind = kind) => {
    const home = homes[id];
    if (k === "personal") return home ? c.why.hasBox(home) : null;
    return home ? null : c.why.noBox;
  };
  const setKind = (k: MailboxKind) => {
    setKindState(k);
    // Perso : une seule personne, la première choisie qui convient
    if (k === "personal" && people.length > 1) setPeople((p) => [p.find((id) => !why(id, k)) ?? p[0]]);
  };
  const toggle = (id: string) =>
    setPeople((p) => (p.includes(id) ? p.filter((x) => x !== id) : kind === "personal" ? [id] : [...p, id]));

  const addressV = address ? verdict(address) : null;
  const aliasBad = effAliases.some((a) => verdict(a).state === "bad");
  const peopleBad = people.some((id) => why(id));
  const checking = [address, ...effAliases].some((a) => a && verdict(a).state === "checking");
  const blocked = !address || addressV?.state === "bad"
    ? c.blocked.address
    : aliasBad ? c.blocked.aliases
    : aliasLocal ? c.blocked.pendingAlias
    : kind === "personal" && !people.length ? c.blocked.owner
    : peopleBad ? c.blocked.people
    : checking ? c.blocked.checking : null;
  const fallbackName = kind === "personal" && people[0] ? nameOf(people[0]) : prettyName(localPart) || c.localPlaceholder;

  const reset = (keep: boolean) => {
    setLocal("");
    setName("");
    setPeople([]);
    setAliases([]);
    setAliasLocal("");
    setQuery("");
    setError(null);
    setDone(null);
    setPhase("edit");
    if (!keep) setKindState("personal");
    check.reset();
  };

  const submit = async () => {
    if (blocked || phase !== "edit") return;
    setPhase("saving");
    setError(null);
    try {
      const r = await mailCreateAction({ address, name: name.trim() || fallbackName, aliases: effAliases, kind, people });
      if (r.ok) {
        remember(domain);
        setDone({ address, message: r.message });
        setPhase("done");
        onCreated(address);
      } else {
        setError(r.message);
        setPhase("edit");
        check.reset();
        // Création partielle possible (boîte créée, lien au compte refusé) : la liste se met à jour
        void revalidatePage();
      }
    } catch (e) {
      setError((e as Error).message);
      setPhase("edit");
    }
  };

  const close = () => {
    if (phase === "saving") return;
    // Boîte créée : la prochaine ouverture repart d'un formulaire vide
    if (phase === "done") reset(false);
    onClose();
  };
  const another = () => {
    reset(true);
    setTimeout(() => localInput.current?.focus());
  };
  const chosen = people.map((id) => users.find((u) => u.discordId === id) ?? { discordId: id, name: id, avatar: null, username: null });
  const domainOptions = domains.map((d) => ({ value: d, label: d }));
  /** Right part of an address field: the domain, or the one being typed after "@" */
  const domainPart = (split: typeof typed, value: string, onPick: (d: string) => void) =>
    split.typed !== null ? (
      split.candidates.length === 1 && <span className="flex shrink-0 items-center gap-1.5 pr-2 text-muted-foreground"><span className="max-sm:hidden">{split.candidates[0]}</span> <Kbd>Tab</Kbd></span>
    ) : (
      <>
        <span className="text-muted-foreground">@</span>
        {domains.length > 1
          ? <Select bare value={value} onChange={onPick} options={domainOptions} aria-label={c.domain} className="mr-0.5 max-w-[55%] shrink-0" />
          : <span className="truncate pr-3 pl-0.5 text-muted-foreground">{value}</span>}
      </>
    );
  const composed = (bad: boolean) => cn(
    fieldClass, "flex items-center gap-0.5 px-0 has-[input:focus-visible]:border-ring has-[input:focus-visible]:ring-3 has-[input:focus-visible]:ring-ring/25",
    bad && "border-destructive has-[input:focus-visible]:border-destructive has-[input:focus-visible]:ring-destructive/20",
  );
  const bareInput = "h-full min-w-0 flex-1 bg-transparent pl-3 outline-none placeholder:text-muted-foreground/80";
  const aliasV = typedAlias ? verdict(typedAlias) : null;

  if (phase === "done" && done) {
    return (
      <Dialog
        open={open} onClose={close} size="sm" description={done.message}
        title={<span className="flex items-start gap-2 break-all"><CircleCheck className="mt-0.5 size-5 shrink-0 text-success-text" /> {c.done.title(done.address)}</span>}
        footer={<><Button variant="outline" onClick={another}><Plus /> {c.done.another}</Button><Button onClick={close}>{c.done.close}</Button></>}
      />
    );
  }

  return (
    <Dialog
      open={open} onClose={close} locked={phase === "saving"} title={c.title} size="lg"
      onOpenAutoFocus={(e) => { e.preventDefault(); localInput.current?.focus(); }}
      footer={
        <>
          <span className={cn("min-w-0 flex-1 text-sm empty:hidden max-sm:order-last sm:empty:block", blocked === c.blocked.checking ? "text-muted-foreground" : "text-warning-text")} aria-live="polite">{localPart && blocked}</span>
          <Button variant="outline" onClick={close} disabled={phase === "saving"}>{c.cancel}</Button>
          <Button onClick={() => void submit()} disabled={!!blocked} loading={phase === "saving"} title={c.submitKeys(navigator.platform.startsWith("Mac") ? "⌘" : "Ctrl")}>
            {phase === "saving" ? c.creating : c.submit}
          </Button>
        </>
      }
    >
      <div
        className="grid grid-cols-[minmax(0,1fr)] gap-6"
        onKeyDown={(e) => {
          if (e.key !== "Enter" || !(e.metaKey || e.ctrlKey)) return;
          e.preventDefault();
          void submit();
        }}
      >
        {domains.length === 0 ? <Notice tone="danger" icon={CircleAlert}>{c.noDomains}</Notice> : (
          <div className="grid gap-1.5">
            <Label htmlFor={`${uid}-local`}>{c.address}</Label>
            <div className={composed(!!localErr || addressV?.state === "bad")}>
              <input
                ref={localInput}
                id={`${uid}-local`}
                value={local}
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                placeholder={c.localPlaceholder}
                aria-invalid={!!localErr || addressV?.state === "bad"}
                aria-describedby={`${uid}-local-status`}
                onChange={(e) => {
                  // Adresse complète collée ou tapée : le domaine est choisi dès qu'il est complet
                  const v = cleanTyped(e.target.value);
                  const sp = splitTyped(v, domains);
                  if (sp.typed !== null && domains.includes(sp.typed)) {
                    setDomain(sp.typed);
                    setLocal(sp.local);
                  } else {
                    keepCaret(e.target, e.target.value, v);
                    setLocal(v);
                  }
                }}
                onKeyDown={(e) => {
                  if ((e.key === "Tab" || e.key === "Enter") && !e.shiftKey && typed.candidates.length === 1 && !e.ctrlKey && !e.metaKey) {
                    if (e.key === "Enter") e.preventDefault();
                    commitDomain();
                  }
                }}
                onBlur={commitDomain}
                className={bareInput}
              />
              {domainPart(typed, domain, setDomain)}
            </div>
            <p id={`${uid}-local-status`} className="flex min-h-4 items-center gap-1.5 text-xs" aria-live="polite">
              {typed.typed !== null && typed.candidates.length > 1 ? <span className="text-muted-foreground">{typed.candidates.join(" · ")}</span>
                : localErr ? <span className="text-destructive-text">{localErr}</span>
                : !addressV ? <span className="text-muted-foreground">{c.addressHint}</span>
                : addressV.state === "checking" ? <><StatusIcon v={addressV} /> <span className="text-muted-foreground">{c.status.checking}</span></>
                : addressV.state === "bad" ? <><StatusIcon v={addressV} /> <span className="text-destructive-text">{addressV.message}</span></>
                : addressV.state === "ok" ? <><StatusIcon v={addressV} /> <span className="text-success-text">{addressV.note ?? c.status.free}</span></>
                : <span className="text-warning-text">{c.status.unchecked(check.error ?? "?")}</span>}
            </p>
          </div>
        )}

        <fieldset className="min-w-0">
          <legend className="mb-1.5 font-medium">{c.sections.kind}</legend>
          <div className="grid gap-2 sm:grid-cols-3">
            {KINDS.map((k) => {
              const Icon = KIND_ICON[k];
              return (
                <label
                  key={k}
                  className={cn(
                    "flex gap-2.5 rounded-lg border p-3 transition-colors has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-ring",
                    kind === k ? "border-primary ring-1 ring-primary" : "hover:border-input hover:bg-muted/40",
                  )}
                >
                  <input type="radio" name={`${uid}-kind`} value={k} checked={kind === k} onChange={() => setKind(k)} className="sr-only" />
                  <Icon className={cn("mt-0.5 size-4 shrink-0", kind === k ? "text-link" : "text-muted-foreground")} />
                  <span><span className="block font-medium">{t.kinds[k].title}</span><span className="mt-0.5 block text-xs text-pretty text-muted-foreground">{t.kinds[k].description}</span></span>
                </label>
              );
            })}
          </div>
        </fieldset>

        <People t={c} kind={kind} users={users} homes={homes} people={people} chosen={chosen} query={query} setQuery={setQuery} why={why} toggle={toggle} />

        <Field label={c.name} optional hint={c.nameHint}>
          {(id, help) => <Input id={id} aria-describedby={help} value={name} onChange={(e) => setName(e.target.value)} placeholder={fallbackName} maxLength={100} />}
        </Field>

        {domains.length > 0 && (
          <div className="grid grid-cols-[minmax(0,1fr)] gap-1.5">
            <Label htmlFor={`${uid}-alias`}>{c.sections.aliases}<span className="font-normal text-muted-foreground"> ({m.common.optional})</span></Label>
            <div className="flex gap-2">
              <div className={composed(!!aliasErr || aliasV?.state === "bad")}>
                <input
                  id={`${uid}-alias`}
                  value={aliasLocal}
                  autoComplete="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  aria-describedby={`${uid}-alias-status`}
                  placeholder={c.aliasPlaceholder}
                  onChange={(e) => {
                    const v = cleanTyped(e.target.value);
                    const sp = splitTyped(v, domains);
                    if (sp.typed !== null && domains.includes(sp.typed)) {
                      setAliasDomain(sp.typed);
                      setAliasLocal(sp.local);
                    } else {
                      keepCaret(e.target, e.target.value, v);
                      setAliasLocal(v);
                    }
                  }}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && !e.metaKey && !e.ctrlKey) {
                      e.preventDefault();
                      addAlias();
                    } else if (e.key === "Backspace" && !aliasLocal && aliases.length) {
                      setAliases((a) => a.slice(0, -1));
                    }
                  }}
                  className={bareInput}
                />
                {domainPart(typedAliasSplit, aliasDomain, (d) => { setAliasDomain(d); setAliasLocal(aliasPart); })}
              </div>
              <Button variant="outline" disabled={!typedAlias || aliases.includes(typedAlias) || typedAlias === address} onClick={addAlias}>{c.addAlias}</Button>
            </div>
            <p id={`${uid}-alias-status`} className="min-h-4 text-xs text-muted-foreground" aria-live="polite">
              {aliasErr ? <span className="text-destructive-text">{aliasErr}</span>
                : typedAlias === address && typedAlias ? <span className="text-destructive-text">{c.status.sameAsAddress}</span>
                : typedAlias && aliases.includes(typedAlias) ? c.duplicate
                : aliasV?.state === "bad" ? <span className="text-destructive-text">{aliasV.message}</span>
                : c.aliasHint}
            </p>
            {(aliases.length > 0 || suggestions.length > 0) && (
              <div className="flex flex-wrap items-center gap-1.5">
                {aliases.map((a) => {
                  const v = a === address ? ({ state: "bad", message: c.status.sameAsAddress } as const) : verdict(a);
                  return (
                    <Chip key={a} title={v.state === "bad" ? v.message : undefined} invalid={v.state === "bad"} removeLabel={c.removeAlias(a)} onRemove={() => setAliases((x) => x.filter((y) => y !== a))}>
                      <StatusIcon v={v} /><span className="truncate">{a}</span>
                    </Chip>
                  );
                })}
                {/* The same name on the other domains, one click away; those that are taken are not offered */}
                {suggestions.filter((s) => verdict(s).state !== "bad").map((s) => <AddButton key={s} onClick={() => setAliases((a) => [...a, s])}><span className="truncate">{s}</span></AddButton>)}
              </div>
            )}
            <Problems items={aliases.map((a) => ({ key: a, name: a, v: verdict(a) })).flatMap(({ key, name: n, v }) => (v.state === "bad" ? [{ key, name: n, message: v.message }] : []))} />
          </div>
        )}

        {error && <Notice tone="danger" icon={CircleAlert} role="alert">{error}</Notice>}
      </div>
    </Dialog>
  );
}

function Problems({ items }: { items: { key: string; name: string; message: string }[] }) {
  if (items.length === 0) return null;
  return (
    <ul className="grid gap-0.5 text-xs text-destructive-text">
      {items.map((i) => <li key={i.key}><span className="font-medium">{i.name}</span> · {i.message}</li>)}
    </ul>
  );
}

function StatusIcon({ v }: { v: Verdict }) {
  if (v.state === "checking") return <Loader2 className="size-3.5 shrink-0 animate-spin text-muted-foreground" />;
  if (v.state === "ok") return <CircleCheck className="size-3.5 shrink-0 text-success-text" />;
  if (v.state === "bad") return <CircleX className="size-3.5 shrink-0 text-destructive-text" />;
  return <CircleAlert className="size-3.5 shrink-0 text-warning-text" />;
}

function People({ t, kind, users, homes, people, chosen, query, setQuery, why, toggle }: {
  t: T["create"];
  kind: MailboxKind;
  users: PickerUser[];
  homes: Record<string, string>;
  people: string[];
  chosen: PickerUser[];
  query: string;
  setQuery: (q: string) => void;
  why: (id: string) => string | null;
  toggle: (id: string) => void;
}) {
  const m = useT();
  const q = query.trim().toLowerCase();
  // Ceux qui conviennent au type d'abord, puis par nom
  const list = users
    .filter((u) => !q || [u.name, u.username ?? "", u.discordId, u.discord ?? ""].some((x) => x.toLowerCase().includes(q)))
    .sort((a, b) => Number(!!why(a.discordId)) - Number(!!why(b.discordId)) || a.name.localeCompare(b.name));
  const rawId = site.discord && DISCORD_ID.test(query.trim()) && !users.some((u) => u.discordId === query.trim() || u.discord === query.trim()) ? query.trim() : null;
  // Chosen people the list does not show: hidden by the search, or a raw Discord ID
  const elsewhere = chosen.filter((u) => !list.some((x) => x.discordId === u.discordId));
  const row = "flex min-h-12 w-full min-w-0 items-center gap-3 border-b px-3 py-1.5 text-left outline-offset-[-2px] transition-colors last:border-b-0 hover:bg-muted/50 disabled:hover:bg-transparent";
  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-1.5">
      <p className="font-medium">{t.sections.people}{kind !== "personal" && <span className="font-normal text-muted-foreground"> ({m.common.optional})</span>}</p>
      <p className="text-xs text-pretty text-muted-foreground">{t.peopleHint[kind]}</p>
      {elsewhere.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {elsewhere.map((u) => <PersonChip key={u.discordId} name={u.name} avatar={u.avatar} id={u.discordId} invalid={!!why(u.discordId)} title={why(u.discordId) ?? undefined} removeLabel={t.removePerson(u.name)} onRemove={() => toggle(u.discordId)} />)}
        </div>
      )}
      <Problems items={chosen.flatMap((u) => { const message = why(u.discordId); return message ? [{ key: u.discordId, name: u.name, message }] : []; })} />
      <div className="mt-0.5 overflow-hidden rounded-md border border-input">
        {(users.length > 6 || site.discord) && <div className="border-b p-1.5"><SearchInput value={query} onChange={setQuery} placeholder={site.discord ? m.users.picker.searchDiscord : m.users.picker.search} /></div>}
        <div role={kind === "personal" ? "radiogroup" : "group"} aria-label={t.sections.people} className="max-h-56 overflow-y-auto">
          {list.map((u) => {
            const sel = people.includes(u.discordId);
            const problem = why(u.discordId);
            const home = homes[u.discordId];
            return (
              <button
                key={u.discordId} type="button" role={kind === "personal" ? "radio" : "checkbox"} aria-checked={sel}
                disabled={!!problem && !sel} title={problem ?? undefined} onClick={() => toggle(u.discordId)}
                className={cn(row, sel && "bg-accent hover:bg-accent")}
              >
                <Avatar src={u.avatar} name={u.name} id={u.discordId} className={cn(!!problem && !sel && "opacity-50")} />
                <span className="min-w-0 flex-1">
                  <span className={cn("block truncate font-medium", !!problem && !sel && "text-muted-foreground")}>{u.name}</span>
                  <span className="block truncate text-xs text-muted-foreground">{home ? (kind === "personal" ? t.hasBox(home) : home) : t.noBox}</span>
                </span>
                {sel && <Check className="size-4 shrink-0 text-link" />}
              </button>
            );
          })}
          {rawId && (
            <button type="button" disabled={!!why(rawId) && !people.includes(rawId)} title={why(rawId) ?? undefined} onClick={() => { toggle(rawId); setQuery(""); }} className={row}>
              <span className="grid size-8 shrink-0 place-items-center rounded-full bg-accent text-accent-foreground"><UserPlus className="size-4" /></span>
              <span className="min-w-0"><span className="block font-medium">{m.users.picker.newUser}</span><span className="block truncate font-mono text-xs text-muted-foreground">{rawId}</span></span>
            </button>
          )}
          {list.length === 0 && !rawId && <p className="p-3 text-muted-foreground">{m.users.picker.empty(site.discord)}</p>}
        </div>
      </div>
    </div>
  );
}
