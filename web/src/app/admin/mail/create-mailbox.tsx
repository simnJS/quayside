// Création guidée d'une boîte mail (onglet Mail) : domaine parmi ceux du serveur mail, partie locale avec aperçu,
// disponibilité vérifiée pendant la frappe (adresse et alias), type (perso, d'équipe, partagée) et personnes.
// Le serveur revérifie tout avant d'écrire : ce qui est montré ici n'est qu'une aide.
import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import {
  AtSign, Check, CircleAlert, CircleCheck, CircleX, Inbox, Loader2, MailPlus, Plus, Search, User as UserIcon, UserPlus, Users, X,
} from "lucide-react";
import { mailCheckAction, mailCreateAction, type MailCheck, type MailboxKind } from "../actions";
import { useUsers, type PickerUser } from "@/components/user-picker";
import { Avatar } from "@/components/ui/avatar";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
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
  const t = useT().mailAdmin;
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
  const panel = useRef<HTMLDivElement>(null);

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

  // Ouverture : focus sur l'adresse, page figée ; fermeture : focus rendu au bouton qui a ouvert
  useEffect(() => {
    if (!open) return;
    const before = document.activeElement as HTMLElement | null;
    const overflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const f = setTimeout(() => (phase === "done" ? panel.current?.querySelector<HTMLElement>("[data-autofocus]") : localInput.current)?.focus());
    return () => {
      clearTimeout(f);
      document.body.style.overflow = overflow;
      before?.focus?.();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  if (!open) return null;

  const close = () => {
    if (phase === "saving") return;
    // Boîte créée : la prochaine ouverture repart d'un formulaire vide
    if (phase === "done") reset(false);
    onClose();
  };
  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") {
      e.stopPropagation();
      close();
    } else if (e.key === "Enter" && (e.metaKey || e.ctrlKey) && phase === "edit") {
      e.preventDefault();
      void submit();
    } else if (e.key === "Tab" && panel.current) {
      // Le focus reste dans la fenêtre
      const els = [...panel.current.querySelectorAll<HTMLElement>("button:not([disabled]),input:not([disabled]):not([type=radio]),input[type=radio]:checked,select,[tabindex='0']")];
      const [first, last] = [els[0], els[els.length - 1]];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last?.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first?.focus();
      }
    }
  };

  const KindIcon = KIND_ICON[kind];
  const chosen = people.map((id) => users.find((u) => u.discordId === id) ?? { discordId: id, name: id, avatar: null, username: null });

  return (
    <div
      className="fixed inset-0 z-50 flex items-end justify-center bg-black/60 backdrop-blur-sm transition-opacity duration-200 starting:opacity-0 sm:items-center sm:p-4 motion-reduce:transition-none"
      onMouseDown={(e) => e.target === e.currentTarget && close()}
    >
      <div
        ref={panel}
        role="dialog"
        aria-modal="true"
        aria-labelledby={`${uid}-title`}
        tabIndex={-1}
        onKeyDown={onKeyDown}
        className="flex max-h-[92dvh] outline-none w-full max-w-2xl flex-col overflow-hidden rounded-t-2xl border bg-card text-card-foreground shadow-2xl transition-[opacity,translate,scale] duration-200 ease-out starting:translate-y-4 starting:opacity-0 sm:max-h-[min(90dvh,880px)] sm:rounded-2xl sm:starting:translate-y-1 sm:starting:scale-[0.98] motion-reduce:transition-none"
      >
        {/* En-tête : titre et aperçu de la boîte, toujours visibles */}
        <div className="border-b bg-gradient-to-b from-primary/[0.07] to-transparent p-4 sm:p-5">
          <div className="flex items-start gap-3">
            <span className="grid size-9 shrink-0 place-items-center rounded-xl bg-primary/15 text-primary"><MailPlus className="size-4.5" /></span>
            <div className="min-w-0 flex-1">
              <h2 id={`${uid}-title`} className="font-semibold tracking-tight">{c.title}</h2>
              <p className="text-sm text-muted-foreground">{c.subtitle}</p>
            </div>
            <Button variant="ghost" size="icon" onClick={close} aria-label={c.close} disabled={phase === "saving"}><X /></Button>
          </div>
          {phase !== "done" && (
            <div className="mt-4 flex items-center gap-3 rounded-xl border bg-card/80 p-3 shadow-xs">
              <span className="grid size-10 shrink-0 place-items-center rounded-full bg-accent text-accent-foreground"><KindIcon className="size-4.5" /></span>
              <div className="min-w-0 flex-1">
                <div className="truncate text-base font-medium sm:text-lg" aria-live="polite">
                  <span className={cn(!localPart && "text-muted-foreground/50")}>{localPart || c.localPlaceholder}</span>
                  <span className="text-muted-foreground">@{domain}</span>
                </div>
                <div className="truncate text-xs text-muted-foreground">
                  {[name.trim() || fallbackName, t.kinds[kind].title, c.summary.aliases(effAliases.length), c.summary.people(people.length)].join(" · ")}
                </div>
              </div>
              {chosen.length > 0 && (
                <div className="hidden -space-x-2 sm:flex">
                  {chosen.slice(0, 4).map((u) => <Avatar key={u.discordId} src={u.avatar} name={u.name} className="size-7 ring-2 ring-card" />)}
                </div>
              )}
              {addressV && <StatusPill v={addressV} t={c} />}
            </div>
          )}
        </div>

        {phase === "done" && done ? (
          <Done address={done.address} message={done.message} t={c} onAnother={() => { reset(true); setTimeout(() => localInput.current?.focus()); }} onClose={close} />
        ) : (
          <>
            <div className="grid grid-cols-[minmax(0,1fr)] gap-6 overflow-y-auto overscroll-contain p-4 sm:p-5">
              {/* 1. Adresse */}
              <Section n={1} title={c.sections.address} complete={addressV?.state === "ok"}>
                {domains.length === 0 ? (
                  <p className="text-sm text-destructive">{c.noDomains}</p>
                ) : (
                  <div className="grid grid-cols-[minmax(0,1fr)] gap-3">
                    <div className="grid gap-1.5">
                      <Label htmlFor={`${uid}-local`}>{c.local}</Label>
                      <div className={cn(
                        "flex h-10 items-center rounded-md border border-input bg-background/60 shadow-xs transition focus-within:border-ring focus-within:ring-2 focus-within:ring-ring/30",
                        (localErr || addressV?.state === "bad") && "border-destructive/60 focus-within:border-destructive focus-within:ring-destructive/20",
                      )}>
                        <input
                          ref={localInput}
                          id={`${uid}-local`}
                          value={local}
                          autoComplete="off"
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
                          className="h-full min-w-0 flex-1 bg-transparent pl-3 text-sm outline-none placeholder:text-muted-foreground/60"
                        />
                        {typed.typed === null ? (
                          <span className="pointer-events-none truncate pr-3 text-sm text-muted-foreground">@{domain}</span>
                        ) : typed.candidates.length === 1 ? (
                          <span className="pointer-events-none flex shrink-0 items-center gap-1.5 pr-2 text-sm text-muted-foreground">
                            <span className="max-sm:hidden">→ {typed.candidates[0]}</span><Kbd>Tab</Kbd>
                          </span>
                        ) : null}
                      </div>
                      <p id={`${uid}-local-status`} className="min-h-4 text-xs" aria-live="polite">
                        {typed.typed !== null && typed.candidates.length > 1 ? <span className="text-muted-foreground">{typed.candidates.join(" · ")}</span>
                          : localErr ? <span className="text-destructive">{localErr}</span>
                          : addressV?.state === "bad" ? <span className="text-destructive">{addressV.message}</span>
                          : addressV?.state === "ok" && addressV.note ? <span className="text-success">{addressV.note}</span>
                          : addressV?.state === "unknown" && check.error ? <span className="text-warning">{c.status.unchecked(check.error)}</span>
                          : null}
                      </p>
                    </div>
                    <div className="grid gap-1.5">
                      <Label id={`${uid}-domain`}>{c.domain}</Label>
                      <div role="radiogroup" aria-labelledby={`${uid}-domain`} className="flex flex-wrap gap-1.5">
                        {domains.map((d) => (
                          <label
                            key={d}
                            className={cn(
                              "flex cursor-pointer items-center gap-1 rounded-full border bg-background/50 px-3 py-1 text-sm text-muted-foreground transition hover:bg-muted has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-ring/40",
                              d === domain && "border-primary/60 bg-primary/10 text-foreground hover:bg-primary/10",
                            )}
                          >
                            <input type="radio" name={`${uid}-domain`} value={d} checked={d === domain} onChange={() => setDomain(d)} className="sr-only" />
                            <AtSign className="size-3.5 opacity-60" />{d}
                          </label>
                        ))}
                      </div>
                    </div>
                    <div className="grid gap-1.5">
                      <Label htmlFor={`${uid}-name`}>{c.name} <span className="font-normal opacity-70">({c.optional})</span></Label>
                      <Input id={`${uid}-name`} value={name} onChange={(e) => setName(e.target.value)} placeholder={fallbackName} maxLength={100} />
                      <p className="text-xs text-muted-foreground">{c.nameHint(fallbackName)}</p>
                    </div>
                  </div>
                )}
              </Section>

              {/* 2. Type */}
              <Section n={2} title={c.sections.kind} complete>
                <div role="radiogroup" aria-label={c.sections.kind} className="grid gap-2 sm:grid-cols-3">
                  {KINDS.map((k) => {
                    const Icon = KIND_ICON[k];
                    return (
                      <label
                        key={k}
                        className={cn(
                          "relative flex cursor-pointer flex-col gap-1 rounded-xl border bg-background/40 p-3 transition hover:bg-muted/60 has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-ring/40",
                          kind === k && "border-primary/60 bg-primary/[0.07] ring-1 ring-primary/30 hover:bg-primary/[0.07]",
                        )}
                      >
                        <input type="radio" name={`${uid}-kind`} value={k} checked={kind === k} onChange={() => setKind(k)} className="sr-only" />
                        <span className="flex items-center gap-2 text-sm font-medium">
                          <Icon className={cn("size-4 text-muted-foreground transition", kind === k && "text-primary")} />
                          {t.kinds[k].title}
                          <Check className={cn("ml-auto size-4 text-primary transition", kind === k ? "scale-100 opacity-100" : "scale-50 opacity-0")} />
                        </span>
                        <span className="text-xs leading-snug text-muted-foreground">{t.kinds[k].description}</span>
                      </label>
                    );
                  })}
                </div>
              </Section>

              {/* 3. Personnes */}
              <Section n={3} title={c.sections.people} optional={kind === "personal" ? undefined : c.optional} complete={people.length > 0 && !peopleBad}>
                <People
                  t={c} kind={kind} users={users} homes={homes} people={people} chosen={chosen} query={query} setQuery={setQuery}
                  why={why} toggle={toggle}
                />
              </Section>

              {/* 4. Alias */}
              <Section n={4} title={c.sections.aliases} optional={c.optional} complete={aliases.length > 0 && !aliasBad}>
                <div className="grid grid-cols-[minmax(0,1fr)] gap-2">
                  <div className="flex gap-2">
                    <div className={cn(
                      "flex h-9 min-w-0 flex-1 items-center rounded-md border border-input bg-background/60 shadow-xs transition focus-within:border-ring focus-within:ring-2 focus-within:ring-ring/30",
                      typedAlias && verdict(typedAlias).state === "bad" && "border-destructive/60",
                    )}>
                      <input
                        value={aliasLocal}
                        autoComplete="off"
                        spellCheck={false}
                        aria-label={c.sections.aliases}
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
                        className="h-full min-w-0 flex-1 bg-transparent pl-3 text-sm outline-none placeholder:text-muted-foreground/60"
                      />
                      <span className="text-sm text-muted-foreground">@</span>
                      <select
                        value={aliasDomain}
                        onChange={(e) => { setAliasDomain(e.target.value); setAliasLocal(aliasPart); }}
                        aria-label={c.domain}
                        className="h-full max-w-[45%] cursor-pointer truncate bg-transparent pr-2 pl-0.5 text-sm text-muted-foreground outline-none"
                      >
                        {domains.map((d) => <option key={d} value={d}>{d}</option>)}
                      </select>
                    </div>
                    <Button
                      type="button" variant="outline" className="h-9"
                      disabled={!typedAlias || aliases.includes(typedAlias) || typedAlias === address}
                      onClick={addAlias}
                    >
                      <Plus /> <span className="max-sm:sr-only">{c.addAlias}</span>
                    </Button>
                  </div>
                  <p className="min-h-4 text-xs text-muted-foreground" aria-live="polite">
                    {aliasErr ? <span className="text-destructive">{aliasErr}</span>
                      : typedAlias === address && typedAlias ? <span className="text-destructive">{c.status.sameAsAddress}</span>
                      : typedAlias && aliases.includes(typedAlias) ? c.duplicate
                      : typedAlias && verdict(typedAlias).state === "bad" ? <span className="text-destructive">{(verdict(typedAlias) as { message: string }).message}</span>
                      : c.aliasHint}
                  </p>
                  {suggestions.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-xs text-muted-foreground">{c.sameName}</span>
                      {suggestions.map((s) => {
                        const v = verdict(s);
                        return (
                          <button
                            key={s} type="button" disabled={v.state === "bad"}
                            title={v.state === "bad" ? v.message : undefined}
                            onClick={() => setAliases((a) => [...a, s])}
                            className="flex cursor-pointer items-center gap-1 rounded-full border border-dashed px-2 py-0.5 text-xs text-muted-foreground transition hover:border-primary/60 hover:bg-primary/5 hover:text-foreground disabled:cursor-not-allowed disabled:line-through disabled:opacity-50"
                          >
                            {v.state === "checking" ? <Loader2 className="size-3 animate-spin" /> : <Plus className="size-3" />}{s}
                          </button>
                        );
                      })}
                    </div>
                  )}
                  {aliases.length > 0 && (
                    <ul className="flex flex-wrap gap-1.5">
                      {aliases.map((a) => {
                        const v = a === address ? ({ state: "bad", message: c.status.sameAsAddress } as const) : verdict(a);
                        return (
                          <li
                            key={a}
                            title={v.state === "bad" ? v.message : undefined}
                            className={cn(
                              "flex items-center gap-1 rounded-full border bg-background/60 py-0.5 pr-0.5 pl-2 text-xs transition duration-200 starting:scale-90 starting:opacity-0",
                              v.state === "bad" && "border-destructive/50 bg-destructive/10 text-destructive",
                            )}
                          >
                            <StatusIcon v={v} />
                            {a}
                            <button
                              type="button" aria-label={c.removeAlias(a)}
                              onClick={() => setAliases((x) => x.filter((y) => y !== a))}
                              className="cursor-pointer rounded-full p-0.5 opacity-60 hover:bg-muted hover:opacity-100"
                            >
                              <X className="size-3" />
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                  {aliases.some((a) => verdict(a).state === "bad") && (
                    <ul className="grid gap-0.5 text-xs text-destructive">
                      {aliases.map((a) => ({ a, v: verdict(a) })).filter(({ v }) => v.state === "bad").map(({ a, v }) => (
                        <li key={a}>{a} : {(v as { message: string }).message}</li>
                      ))}
                    </ul>
                  )}
                </div>
              </Section>

              {error && (
                <div role="alert" className="flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-sm text-destructive starting:opacity-0 transition">
                  <CircleAlert className="mt-0.5 size-4 shrink-0" /> <span>{error}</span>
                </div>
              )}
            </div>

            {/* Pied : raccourcis, raison d'un bouton grisé, actions */}
            <div className="flex flex-wrap items-center gap-3 border-t bg-muted/30 px-4 py-3 sm:px-5">
              <div className="hidden items-center gap-3 text-xs text-muted-foreground md:flex">
                <span><Kbd>Esc</Kbd> {c.keys.close}</span>
                <span><Kbd>{navigator.platform.startsWith("Mac") ? "⌘" : "Ctrl"}</Kbd> <Kbd>↵</Kbd> {c.keys.create}</span>
              </div>
              <span className={cn("min-w-0 flex-1 truncate text-right text-xs", blocked === c.blocked.checking ? "text-muted-foreground" : "text-warning")} aria-live="polite">
                {localPart && blocked}
              </span>
              <div className="flex gap-2 max-sm:w-full">
                <Button type="button" variant="ghost" onClick={close} disabled={phase === "saving"} className="max-sm:flex-1">{c.cancel}</Button>
                <Button type="button" onClick={() => void submit()} disabled={!!blocked || phase !== "edit"} className="max-sm:flex-[2]">
                  {phase === "saving" ? <><Loader2 className="animate-spin" /> {c.creating}</> : <><MailPlus /> {c.submit}</>}
                </Button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function Section({ n, title, optional, complete, children }: {
  n: number; title: string; optional?: string; complete?: boolean; children: React.ReactNode;
}) {
  return (
    <section className="grid grid-cols-[minmax(0,1fr)] gap-2.5">
      <h3 className="flex items-center gap-2 text-sm font-medium">
        <span className={cn(
          "grid size-5 place-items-center rounded-full text-[11px] font-semibold tabular-nums transition-colors duration-300",
          complete ? "bg-success/15 text-success" : "bg-muted text-muted-foreground",
        )}>
          {complete ? <Check className="size-3" strokeWidth={3} /> : n}
        </span>
        {title}
        {optional && <span className="text-xs font-normal text-muted-foreground">{optional}</span>}
      </h3>
      {children}
    </section>
  );
}

function StatusIcon({ v }: { v: Verdict }) {
  if (v.state === "checking") return <Loader2 className="size-3 animate-spin text-muted-foreground" />;
  if (v.state === "ok") return <CircleCheck className="size-3 text-success" />;
  if (v.state === "bad") return <CircleX className="size-3" />;
  return <CircleAlert className="size-3 text-warning" />;
}

function StatusPill({ v, t }: { v: Verdict; t: T["create"] }) {
  const [label, cls] =
    v.state === "checking" ? [t.status.checking, "bg-muted text-muted-foreground"]
      : v.state === "ok" ? [t.status.free, "bg-success/15 text-success"]
      : v.state === "bad" ? [v.message, "bg-destructive/15 text-destructive"]
      : ["?", "bg-warning/15 text-warning"];
  return (
    <span
      key={v.state}
      title={label}
      className={cn("flex max-w-[45%] shrink-0 items-center gap-1 rounded-full px-2 py-1 text-xs font-medium transition duration-200 starting:scale-90 starting:opacity-0 motion-reduce:transition-none", cls)}
    >
      {v.state === "checking" ? <Loader2 className="size-3.5 animate-spin" />
        : v.state === "ok" ? <CircleCheck className="size-3.5" />
        : v.state === "bad" ? <CircleX className="size-3.5" /> : <CircleAlert className="size-3.5" />}
      <span className="truncate max-sm:hidden">{label}</span>
    </span>
  );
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
  const q = query.trim().toLowerCase();
  // Ceux qui conviennent au type d'abord, puis par nom
  const list = users
    .filter((u) => !q || [u.name, u.username ?? "", u.discordId, u.discord ?? ""].some((x) => x.toLowerCase().includes(q)))
    .sort((a, b) => Number(!!why(a.discordId)) - Number(!!why(b.discordId)) || a.name.localeCompare(b.name));
  const rawId = site.discord && DISCORD_ID.test(query.trim()) && !users.some((u) => u.discordId === query.trim() || u.discord === query.trim()) ? query.trim() : null;
  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-2.5">
      <p className="text-xs text-muted-foreground">{t.peopleHint[kind]}</p>
      {chosen.length > 0 && (
        <ul className="flex flex-wrap gap-1.5">
          {chosen.map((u) => {
            const problem = why(u.discordId);
            return (
              <li
                key={u.discordId}
                title={problem ?? undefined}
                className={cn(
                  "flex items-center gap-1.5 rounded-full border bg-background/60 py-0.5 pr-0.5 pl-0.5 text-xs transition duration-200 starting:scale-90 starting:opacity-0",
                  problem ? "border-destructive/50 bg-destructive/10 text-destructive" : "border-primary/40 bg-primary/10",
                )}
              >
                <Avatar src={u.avatar} name={u.name} className="size-5" />
                {u.name}
                <button type="button" aria-label={t.removePerson(u.name)} onClick={() => toggle(u.discordId)}
                  className="cursor-pointer rounded-full p-0.5 opacity-60 hover:bg-muted hover:opacity-100">
                  <X className="size-3" />
                </button>
              </li>
            );
          })}
        </ul>
      )}
      {chosen.some((u) => why(u.discordId)) && (
        <ul className="grid gap-0.5 text-xs text-destructive">
          {chosen.filter((u) => why(u.discordId)).map((u) => <li key={u.discordId}>{u.name} : {why(u.discordId)}</li>)}
        </ul>
      )}
      {users.length > 6 && (
        <div className="relative">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input value={query} onChange={(e) => setQuery(e.target.value)} placeholder={t.search} className="h-8 pl-8 text-xs" aria-label={t.search} />
        </div>
      )}
      <div role={kind === "personal" ? "radiogroup" : "group"} aria-label={t.sections.people} className="grid max-h-64 grid-cols-[minmax(0,1fr)] gap-1.5 overflow-y-auto rounded-lg sm:grid-cols-2">
        {list.map((u) => {
          const sel = people.includes(u.discordId);
          const problem = why(u.discordId);
          const home = homes[u.discordId];
          return (
            <button
              key={u.discordId}
              type="button"
              role={kind === "personal" ? "radio" : "checkbox"}
              aria-checked={sel}
              disabled={!!problem && !sel}
              title={problem ?? undefined}
              onClick={() => toggle(u.discordId)}
              className={cn(
                "flex min-w-0 cursor-pointer items-center gap-2.5 rounded-lg border p-2 text-left transition",
                sel ? (problem ? "border-destructive/50 bg-destructive/10" : "border-primary/50 bg-primary/[0.08] ring-1 ring-primary/25") : "bg-background/40 hover:bg-muted/60",
                !!problem && !sel && "cursor-not-allowed opacity-50 hover:bg-background/40",
              )}
            >
              <span className="relative shrink-0">
                <Avatar src={u.avatar} name={u.name} className="size-8" />
                <span className={cn(
                  "absolute -right-1 -bottom-1 grid size-4 place-items-center rounded-full bg-primary text-primary-foreground ring-2 ring-card transition duration-200",
                  sel ? "scale-100 opacity-100" : "scale-50 opacity-0",
                )}>
                  <Check className="size-2.5" strokeWidth={3} />
                </span>
              </span>
              <span className="min-w-0 flex-1">
                <span className="block truncate text-sm font-medium">{u.name}</span>
                <span className="block truncate text-[11px] text-muted-foreground">
                  {home ? (kind === "personal" ? t.hasBox(home) : home) : t.noBox}
                </span>
              </span>
            </button>
          );
        })}
        {rawId && (
          <button
            type="button"
            disabled={!!why(rawId) && !people.includes(rawId)}
            title={why(rawId) ?? undefined}
            onClick={() => { toggle(rawId); setQuery(""); }}
            className="flex cursor-pointer items-center gap-2.5 rounded-lg border border-dashed p-2 text-left transition hover:bg-muted/60 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <span className="grid size-8 place-items-center rounded-full bg-accent text-accent-foreground"><UserPlus className="size-4" /></span>
            <span className="min-w-0">
              <span className="block text-sm">{t.newId}</span>
              <span className="block truncate font-mono text-[11px] text-muted-foreground">{rawId}</span>
            </span>
          </button>
        )}
        {list.length === 0 && !rawId && <p className="p-2 text-xs text-muted-foreground">{t.noMatch}</p>}
      </div>
      {people.length === 0 && kind !== "personal" && <p className="text-xs text-muted-foreground">{t.nobody}</p>}
    </div>
  );
}

function Done({ address, message, t, onAnother, onClose }: {
  address: string; message: string; t: T["create"]; onAnother: () => void; onClose: () => void;
}) {
  return (
    <div className="grid place-items-center gap-4 px-6 py-10 text-center">
      <span className="relative grid size-14 place-items-center rounded-full bg-success/15 text-success transition duration-500 ease-out starting:scale-50 starting:opacity-0 motion-reduce:transition-none">
        <CircleCheck className="size-7" />
      </span>
      <div className="grid gap-1">
        <h3 className="text-lg font-semibold tracking-tight break-all">{t.done.title(address)}</h3>
        <p className="max-w-md text-sm text-muted-foreground">{message}</p>
      </div>
      <div className="flex flex-wrap justify-center gap-2">
        <Button variant="outline" onClick={onAnother}><Plus /> {t.done.another}</Button>
        <Button data-autofocus autoFocus onClick={onClose}>{t.done.close}</Button>
      </div>
    </div>
  );
}

export function Kbd({ children, className }: { children: React.ReactNode; className?: string }) {
  return (
    <kbd className={cn("inline-grid min-w-5 place-items-center rounded border border-b-2 bg-background px-1 font-sans text-[10px] leading-4 font-medium text-muted-foreground", className)}>
      {children}
    </kbd>
  );
}
