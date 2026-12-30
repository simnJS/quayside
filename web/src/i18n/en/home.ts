import type { Messages } from "../fr";

const home: Messages["home"] = {
  preview: (name) => ["Preview of the hub as ", name, " sees it. Read-only."],
  leavePreview: "Leave preview",
  services: "Services",
  servicesOf: (name) => `Services of ${name}`,
  search: "Search services",
  noMatch: (q) => `No service matches “${q}”`,
  noServices: "No services yet",
  noServicesHint: "Ask an admin to give you access.",
  mailboxes: "Mailboxes",
  loginBox: "Main mailbox",
  otherBox: "Shared mailbox",
  descriptions: {
    traefik: "Reverse proxy and certificates",
    mail: "Your mailbox",
    webmail: "Former webmail address",
    "mail-admin": "Mail server administration (Stalwart)",
  },
  online: "Online",
  offline: "Offline",
  unreachable: "unreachable",
  checking: "Checking…",
};

export default home;
