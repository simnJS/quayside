import { redirect, type LoaderFunctionArgs } from "react-router";
import { messages } from "./i18n";
import type { Site } from "./site";
import type { PickerUser, User } from "./types";

/** Réponse de `GET /api/page` : utilisateur connecté, comptes pour les sélecteurs (admin), données de la page.
 *  `idLists` (admin) : l'agent a au moins une liste d'IDs à gérer */
export type Page<T> = { me: User; users?: PickerUser[]; idLists?: boolean; title: string | null; data: T };

type Injected = {
  path?: string;
  search?: string;
  page?: Page<unknown>;
  login?: boolean;
  notFound?: boolean;
  error?: string;
  me?: User;
  users?: PickerUser[];
  idLists?: boolean;
  site?: Site;
};

declare global {
  interface Window {
    __HUB__?: Injected;
  }
}

/** Données injectées dans le HTML par le serveur pour la première page (consommées une seule fois) */
let injected: Injected | undefined = typeof window !== "undefined" ? window.__HUB__ : undefined;

export function initialState() {
  return injected;
}

export class HttpError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

function sameSearch(a: URLSearchParams, b: string | undefined) {
  const x = [...a.entries()].sort().map(([k, v]) => `${k}=${v}`).join("&");
  const y = [...new URLSearchParams(b ?? "").entries()].sort().map(([k, v]) => `${k}=${v}`).join("&");
  return x === y;
}

let last: Page<unknown> | undefined;

/** Dernière page chargée (pour garder l'en-tête et le layout admin quand une page échoue) */
export function lastPage() {
  return last;
}

/** Loader commun à toutes les pages : données injectées au premier chargement, sinon `GET /api/page` */
export async function pageLoader(args: LoaderFunctionArgs) {
  const page = await loadPage(args);
  last = page;
  return page;
}

async function loadPage({ request }: LoaderFunctionArgs): Promise<Page<unknown>> {
  const url = new URL(request.url);
  const first = injected;
  injected = undefined;
  // Données injectées dans le HTML : seulement pour la page qui les a demandées
  if (first && first.path === url.pathname && sameSearch(url.searchParams, first.search)) {
    if (first.me) last = { me: first.me, users: first.users ?? undefined, idLists: first.idLists, title: null, data: null };
    if (first.page) return first.page;
    if (first.notFound) throw new HttpError(404, "This page could not be found.");
    if (first.error) throw new HttpError(500, first.error);
  }
  const q = new URLSearchParams(url.searchParams);
  q.set("path", url.pathname);
  const res = await fetch(`/api/page?${q}`, { headers: { Accept: "application/json" }, signal: request.signal, credentials: "same-origin" });
  const body = await res.json().catch(() => ({}));
  if (res.status === 401) {
    // Session expirée : connexion complète (redirection vers le serveur d'identité)
    window.location.assign(body.redirect ?? "/login");
    return new Promise<never>(() => {});
  }
  if (body.redirect) throw redirect(body.redirect);
  if (res.status === 404) throw new HttpError(404, "This page could not be found.");
  if (!res.ok) throw new HttpError(res.status, body.error ?? messages().common.serverError(res.status));
  return body as Page<unknown>;
}

// Actions de lecture : pas de revalidation (comme les server actions sans revalidatePath)
const READ_ONLY = new Set([
  "stackLogs", "stackEnvReveal", "stackConsole", "ghRepos", "ghBranches", "appDetail", "appBuildLog",
  "metricsSnapshot", "metricsSeries", "alertsTest", "mailCheckAction",
]);

let revalidate: (() => unknown) | null = null;

/** Branché sur le routeur : relance les loaders de la page affichée */
export function onRevalidate(fn: () => unknown) {
  revalidate = fn;
}

/** Recharge les données de la page (textes du serveur dans la nouvelle langue) */
export function revalidatePage() {
  return revalidate?.();
}

/** Appel d'une action serveur (équivalent des server actions) : `POST /api/action/<nom>` avec les arguments.
 *  Après une écriture réussie, la page est rechargée comme après un `revalidatePath`. */
export async function call<T>(name: string, ...args: unknown[]): Promise<T> {
  const res = await fetch(`/api/action/${name}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    credentials: "same-origin",
    body: JSON.stringify({ args }),
  });
  const body = await res.json().catch(() => null);
  if (res.status === 401) {
    window.location.assign(`/login?next=${encodeURIComponent(window.location.pathname)}`);
    return new Promise<never>(() => {});
  }
  if (res.status === 403) {
    window.location.assign("/");
    return new Promise<never>(() => {});
  }
  if (!res.ok) throw new Error(body?.error ?? messages().common.serverError(res.status));
  if (!READ_ONLY.has(name) && (name === "cdnTokenCreate" || body?.ok === true)) await revalidate?.();
  return body as T;
}

/** Objet simple depuis un FormData (les actions de formulaire reçoivent leurs champs ainsi) */
export function formObject(fd: FormData) {
  const o: Record<string, string> = {};
  fd.forEach((v, k) => {
    if (typeof v === "string") o[k] = v;
  });
  return o;
}
