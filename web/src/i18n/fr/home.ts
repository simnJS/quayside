import type { ReactNode } from "react";

export default {
  /** `name` : élément React avec une `key` */
  preview: (name: ReactNode) => ["Aperçu : le hub tel que le voit ", name, ". Lecture seule, rien n'est ouvert en son nom."],
  leavePreview: "Quitter l'aperçu",
  hello: (name: string) => `Salut ${name} 👋`,
  services: "Tes services",
  servicesCount: (n: number) => `${n} service${n > 1 ? "s" : ""} accessible${n > 1 ? "s" : ""} avec ton compte.`,
  noServices: "Aucun service pour l'instant",
  noServicesHint: "Demande à un admin de te donner un accès.",
  mailboxes: "Tes boîtes mail",
  mailboxesHint: "Toutes visibles dans le webmail après une seule connexion.",
  loginBox: "Tu arrives dans celle-ci",
  otherBox: "Dans ton webmail",
  /** Description des services connus (celle du serveur d'identité passe avant) */
  descriptions: {
    traefik: "Reverse proxy et certificats",
    analytics: "Statistiques des sites (Umami)",
    mail: "Ta boîte mail",
    webmail: "Ancienne adresse du webmail (→ Mail)",
    "mail-admin": "Administration Stalwart",
  } as Record<string, string>,
  online: (ms: number | null) => `En ligne · ${ms} ms`,
  offline: "Hors ligne",
  unreachable: "injoignable",
  checking: "Vérification…",
};
