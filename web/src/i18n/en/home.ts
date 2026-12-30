import type { Messages } from "../fr";

const home: Messages["home"] = {
  preview: (name) => ["Preview: the hub as ", name, " sees it. Read-only, nothing is opened on their behalf."],
  leavePreview: "Leave preview",
  hello: (name) => `Hi ${name} 👋`,
  services: "Your services",
  servicesCount: (n) => `${n} service${n > 1 ? "s" : ""} available with your account.`,
  noServices: "No services yet",
  noServicesHint: "Ask an admin to give you access.",
  mailboxes: "Your mailboxes",
  mailboxesHint: "All visible in the webmail after a single sign-in.",
  loginBox: "You sign in to this one",
  otherBox: "In your webmail",
  descriptions: {
    traefik: "Reverse proxy and certificates",
    analytics: "Website analytics (Umami)",
    mail: "Your mailbox",
    webmail: "Former webmail address (→ Mail)",
    "mail-admin": "Stalwart administration",
  },
  online: (ms) => `Online · ${ms} ms`,
  offline: "Offline",
  unreachable: "unreachable",
  checking: "Checking…",
};

export default home;
