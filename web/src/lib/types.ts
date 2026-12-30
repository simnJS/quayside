// Types partagés avec le serveur Rust (mêmes formes JSON que la version Next)

export const ADMINS = "admins";

/** Moyens de connexion d'un compte */
export type SignIn = {
  password: boolean;
  /** Mot de passe temporaire pas encore changé */
  passwordChangeRequired: boolean;
  discord: boolean;
  /** Vrai ID Discord : celui du compte, ou celui qui lui est lié */
  discordId: string | null;
};

/** Compte local (identifiant et mot de passe), par opposition à un compte créé depuis Discord */
export const isLocalId = (id: string) => id.startsWith("local-");

export type User = {
  /** Identifiant stable du compte : un ID Discord, ou `local-…` pour un compte local (nom historique) */
  discordId: string;
  /** Identifiant de connexion d'un compte local ; `discord-<id>` pour les comptes importés */
  username: string;
  name: string;
  /** E-mail du compte, venu de Discord (peut être vide) ; sans rapport avec la boîte mail (`mailbox`) */
  email: string;
  /** Vérifié chez Discord */
  emailVerified: boolean;
  avatar: string | null;
  isActive: boolean;
  admin: boolean;
  /** Noms des groupes : `admins`, `app:<slug>` */
  groups: string[];
  /** Boîte mail liée (claim OIDC `mailbox`, lu par Stalwart) */
  mailbox: string | null;
  /** Webmail du hub disponible (boîte liée et webmail activé côté serveur) ; seulement dans `me` */
  webmail?: boolean;
  discordUsername: string | null;
  /** ISO 8601 */
  lastLogin: string | null;
};

export type AppKind = "oidc" | "forward" | "other";

export type App = {
  slug: string;
  name: string;
  launchUrl: string;
  description: string;
  kind: AppKind;
};

export type IdEvent = {
  id: string;
  /** ISO 8601 */
  at: string;
  action: "login" | "login_failed" | "logout" | "authorize";
  discordId: string | null;
  username: string | null;
  app: string | null;
  ip: string | null;
  place: string | null;
};

export function appGroup(slug: string) {
  return slug === ADMINS ? ADMINS : `app:${slug}`;
}

export function isAdmin(user: User) {
  return user.admin || user.groups.includes(ADMINS);
}

/** CDN perso (hub → Fichiers) : groupe app:cdn ou admins. */
export function canUseCdn(user: User) {
  return isAdmin(user) || user.groups.includes("app:cdn");
}

export function groupNames(user: User) {
  return user.groups;
}

export function appHost(app: App) {
  try {
    return new URL(app.launchUrl).host;
  } catch {
    return null;
  }
}

export type MailAccount = {
  id: string;
  name: string;
  domainId: string;
  emailAddress: string;
  description: string | null;
  aliases: string[];
  /** "User" = boîte personnelle (liée à un compte), "Group" = boîte partagée */
  type: "User" | "Group";
  /** Pour une boîte partagée : adresses des boîtes personnelles membres */
  members: string[];
};
export type StackContainer = { name: string; service: string; state: string; status: string; health: string; image: string };
export type Router = {
  name: string;
  container: string;
  rule: string;
  hosts: string[];
  paths: string[];
  middlewares: string[];
  priority: number | null;
  service: string | null;
};
export type Port = { container: string; port: number; published: string; protocol: string };
export type Stack = {
  name: string;
  containers: StackContainer[];
  deployable: boolean;
  routers: Router[];
  ports: Port[];
  ssoLocked: boolean;
};
export type StackDetail = {
  name: string;
  containers: StackContainer[];
  routers: Router[];
  ports: Port[];
  urls: string[];
  compose: string;
  env: { key: string; length: number }[];
  readOnly: boolean;
  deployable: boolean;
  ssoLocked: boolean;
  /** Console de serveur (ex. RCON Minecraft) : service et commande exécutée avec la ligne tapée */
  console: { service: string; command: string[] } | null;
  /** Stack déployée depuis GitHub (app.json) */
  app: boolean;
};
export type Repo = { repo: string; private: boolean; branch: string; pushedAt: string };
export type Build = {
  id: string;
  status: "en attente" | "en cours" | "déployé" | "échec";
  reason: string;
  sha: string | null;
  tag?: string;
  message: string | null;
  author: string | null;
  queuedAt: string;
  startedAt: string | null;
  endedAt: string | null;
  error?: string;
};
export type AppDetail = {
  repo: string;
  branch: string;
  dockerfile: string;
  context: string;
  builds: Build[];
  current: string | null;
  webhookUrl: string;
  webhookSecret: boolean;
};
export type HostSample = {
  cpu: number; load1: number; mem_used: number; mem_total: number; swap_used: number; swap_total: number;
  disk_used: number; disk_total: number; disk_read: number; disk_write: number; net_rx: number; net_tx: number;
};
export type ContainerSnap = StackContainer & {
  stack: string; cpu?: number; mem?: number; mem_limit?: number; net_rx?: number; net_tx?: number;
};
export type MetricsSnapshot = { host: HostSample | null; at: number; containers: ContainerSnap[]; interval: number; cores: number };
export type MetricsSeries = { step: number; columns: string[]; rows: (number | null)[][] };
export type AlertRule = { enabled: boolean; threshold: number; minutes: number };
export type AlertsConfig = {
  webhook: string; webhookSet: boolean; enabled: boolean;
  cpu: AlertRule; mem: AlertRule; disk: AlertRule; containers: { enabled: boolean }; active: string[];
};

/** Compte proposé par les sélecteurs d'utilisateur (layout admin) */
export type PickerUser = {
  discordId: string; name: string; avatar: string | null; username: string | null;
  /** Vrai ID Discord, null pour un compte local sans Discord */
  discord?: string | null;
};

/** Résultat d'une action d'administration (toast) */
export type ActionResult = {
  ok: boolean; message: string; log?: string;
  /** Mot de passe temporaire d'un compte, donné une seule fois */
  temporaryPassword?: string;
};
