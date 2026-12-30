import type { ReactNode } from "react";

export default {
  /** `name` : élément React avec une `key` */
  preview: (name: ReactNode) => ["Aperçu du hub tel que ", name, " le voit. Lecture seule."],
  leavePreview: "Quitter l'aperçu",
  services: "Services",
  servicesOf: (name: string) => `Services de ${name}`,
  search: "Rechercher un service",
  noMatch: (q: string) => `Aucun service pour « ${q} »`,
  noServices: "Aucun service pour l'instant",
  noServicesHint: "Demande à un admin de te donner un accès.",
  mailboxes: "Boîtes mail",
  loginBox: "Boîte principale",
  otherBox: "Boîte partagée",
  /** Description des services connus (celle du serveur d'identité passe avant) */
  descriptions: {
    traefik: "Reverse proxy et certificats",
    mail: "Ta boîte mail",
    webmail: "Ancienne adresse du webmail",
    "mail-admin": "Administration du serveur mail (Stalwart)",
  } as Record<string, string>,
  online: "En ligne",
  offline: "Hors ligne",
  unreachable: "injoignable",
  checking: "Vérification…",
};
