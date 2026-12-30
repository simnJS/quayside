// Langue de l'interface (anglais ou français). Un dictionnaire typé par langue (`src/i18n/fr.ts`, dont le type
// impose les mêmes clés à `en.ts`), chargé à la demande : on ne télécharge que celui de la langue affichée.
// Le choix est gardé dans le cookie `lang`, que lit aussi le serveur (titres, messages d'erreur, `<html lang>`) ; sans
// cookie, le serveur part d'Accept-Language, puis de HUB_DEFAULT_LANG, et écrit la langue retenue dans `<html lang>`, d'où part la SPA.
import { useSyncExternalStore } from "react";
import type { Messages } from "@/i18n/fr";

export type { Messages };
export type Lang = "fr" | "en";

/** Langues proposées, chacune nommée dans sa langue */
export const LANGS: Record<Lang, string> = { fr: "Français", en: "English" };

const LOAD: Record<Lang, () => Promise<{ default: Messages }>> = {
  fr: () => import("@/i18n/fr"),
  en: () => import("@/i18n/en"),
};

/** Locale des formats `Intl` (dates, nombres) */
const LOCALES: Record<Lang, string> = { fr: "fr-FR", en: "en-GB" };

type State = { lang: Lang; m: Messages };
let state: State | undefined;
const listeners = new Set<() => void>();

/** Avant le premier rendu : dictionnaire de la langue choisie par le serveur */
export async function initI18n() {
  const lang: Lang = document.documentElement.lang === "fr" ? "fr" : "en";
  state = { lang, m: (await LOAD[lang]()).default };
}

function current(): State {
  if (!state) throw new Error("initI18n() n'a pas été appelé");
  return state;
}

function subscribe(fn: () => void) {
  listeners.add(fn);
  return () => void listeners.delete(fn);
}

/** Langue et textes ; le composant se redessine quand la langue change */
export function useI18n() {
  return useSyncExternalStore(subscribe, current);
}

/** Textes de la langue affichée : `const t = useT(); t.header.services` */
export function useT() {
  return useI18n().m;
}

/** Hors composant (helpers, toasts lancés après un `await`) */
export function messages() {
  return current().m;
}

export function lang() {
  return current().lang;
}

export function locale() {
  return LOCALES[current().lang];
}

/** Change la langue : cookie d'un an, `<html lang>`, puis rendu dans la nouvelle langue */
export async function setLang(lang: Lang) {
  if (lang === current().lang) return;
  const m = (await LOAD[lang]()).default;
  const secure = location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `lang=${lang}; Path=/; Max-Age=31536000; SameSite=Lax${secure}`;
  document.documentElement.lang = lang;
  state = { lang, m };
  listeners.forEach((fn) => fn());
}

/** « il y a 3 heures » / « dans 7 jours » ; `never` si pas de date */
export function timeAgo(iso: string | number | null | undefined) {
  if (iso == null || iso === "") return messages().common.never;
  const diff = Math.round((new Date(iso).getTime() - Date.now()) / 1000);
  const a = Math.abs(diff);
  const rtf = new Intl.RelativeTimeFormat(locale(), { numeric: "auto" });
  if (a < 60) return rtf.format(diff, "second");
  if (a < 3600) return rtf.format(Math.round(diff / 60), "minute");
  if (a < 86400) return rtf.format(Math.round(diff / 3600), "hour");
  return rtf.format(Math.round(diff / 86400), "day");
}

/** Date et heure courtes (infobulles, journaux) */
export function dateTime(d: string | number | Date, opts: Intl.DateTimeFormatOptions = { dateStyle: "short", timeStyle: "medium" }) {
  return new Date(d).toLocaleString(locale(), opts);
}

/** Taille lisible : « 1,5 Mo » / « 1.5 MB » (entier à partir de 100) */
export function bytes(v: number) {
  const units = messages().common.units;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  const digits = v >= 100 || i === 0 ? 0 : 1;
  return `${v.toLocaleString(locale(), { minimumFractionDigits: digits, maximumFractionDigits: digits, useGrouping: false })} ${units[i]}`;
}

/** Pourcentage arrondi : « 42 % » / « 42% » */
export function pct(v: number) {
  return (v / 100).toLocaleString(locale(), { style: "percent", maximumFractionDigits: 0 });
}
