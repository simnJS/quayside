// What this installation is: injected by the server in every page (`window.__HUB__.site`, server/src/spa.rs), fixed for
// the life of the page. Never write a site name or a domain in the interface: read it here.

/** Optional modules (`Config::modules()` in server/src/config.rs): one that is not listed has no tab, link or route */
export type Module = "agent" | "cdn" | "mail" | "mailAdmin";
export type Site = {
  name: string; baseDomain: string; modules: Module[];
  /** Ways to sign in that are on */
  discord: boolean; password: boolean;
  /** Page where everyone manages their own account (password, Discord link); null with a separate identity server */
  accountUrl: string | null;
};

/** Without injected data (Vite dev server): every module shown */
const DEV: Site = { name: "Hub", baseDomain: "example.com", modules: ["agent", "cdn", "mail", "mailAdmin"], discord: true, password: true, accountUrl: null };

export const site: Site = window.__HUB__?.site ?? DEV;

export const hasModule = (m: Module) => site.modules.includes(m);

/** Tab title: "<page> · <site>" */
export const pageTitle = (title?: string | null) => (title ? `${title} · ${site.name}` : site.name);
