// Gestionnaire de stacks et apps GitHub : mêmes signatures que les server actions de la version Next
import { call } from "@/lib/api";
import type { ActionResult, AppDetail, Repo } from "@/lib/types";

/** Logs d'une stack : les dernières lignes, ou celles depuis `since` (suivi en direct). */
export const stackLogs = (stack: string, service: string | null, since: string | null) =>
  call<{ text: string; now: string; error?: string }>("stackLogs", stack, service, since);

export const stackEnvReveal = (stack: string, key: string) => call<string | null>("stackEnvReveal", stack, key);

/** Envoie une ligne à la console de la stack (commande déclarée, jamais de shell). */
export const stackConsole = (stack: string, line: string) => call<{ ok: boolean; output: string }>("stackConsole", stack, line);

export const stackOp = (stack: string, action: "start" | "stop" | "restart" | "up" | "pull", service?: string) =>
  call<ActionResult>("stackOp", stack, action, service ?? null);

/** Enregistre compose.yaml et/ou des variables (null = supprimer), validé puis appliqué par l'agent. */
export const stackSave = (stack: string, compose: string | null, env: Record<string, string | null> | null) =>
  call<ActionResult>("stackSave", stack, compose, env);

export type NewStack = {
  name: string;
  mode: "image" | "compose";
  image?: string;
  port?: number;
  domain?: string;
  volume?: string;
  compose?: string;
  env: Record<string, string>;
  discord: boolean;
};

export const stackCreate = (s: NewStack) => call<ActionResult>("stackCreate", s);

// --- Apps depuis GitHub ----------------------------------------------------------------------------------------
export const ghRepos = () => call<Repo[]>("ghRepos");
export const ghBranches = (repo: string) => call<string[]>("ghBranches", repo);

export type NewApp = {
  name: string;
  repo: string;
  branch: string;
  port?: number;
  domain?: string;
  volume?: string;
  dockerfile?: string;
  env: Record<string, string>;
  discord: boolean;
};

export const appCreate = (a: NewApp) => call<ActionResult>("appCreate", a);
export const appDetail = (name: string) => call<AppDetail>("appDetail", name);
export const appBuildLog = (name: string, build: string, offset: number) =>
  call<{ text: string; offset: number }>("appBuildLog", name, build, offset);
export const appDeploy = (name: string) => call<ActionResult>("appDeploy", name);
export const appRollback = (name: string, build: string) => call<ActionResult>("appRollback", name, build);
export const appWebhookInstall = (name: string) => call<ActionResult>("appWebhookInstall", name);

/** Supprime une stack (ou une app) : arrêt, données mises de côté sur le serveur, webhook et DNS retirés, commit. */
export const stackDelete = (stack: string) => call<ActionResult>("stackDelete", stack);
