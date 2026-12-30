import type { Messages } from "../fr";

const services: Messages["services"] = {
  states: {
    discord: "Account required",
    oidc: "Native sign-in",
    exception: "Public (exception)",
    basic: "Password",
    public: "Public",
  },
  filters: { all: "All", discord: "Protected", public: "Public" },
  services: "Services",
  protected: "Protected",
  admins: "Admins (full access)",
  search: "Service, domain…",
  critical: "critical infra",
  noHttp: "No HTTP exposure (Traefik).",
  lock: {
    remove: "Stop requiring an account",
    enable: "Require an account",
    confirmRemove: (target) => `Stop requiring an account for ${target}? The service will become public.`,
    title: "Require an account to open this service",
    hint: "Only admins and the allowed accounts (on the right) will be able to open the service. The stack is recreated and the change is committed to git.",
    paths: "Optional public paths: /api/webhook, /health",
    cancel: "Cancel",
    submit: "Enable",
  },
  access: {
    unmanaged: "No hub-managed access for this service.",
    noApp: "No app: no access control. Enable the lock on the left to create one.",
    adminsAll: "Admins have access to everything.",
    adminsOnly: "Admins only",
    remove: (name) => `Remove ${name}`,
    confirmRevoke: (app, name) => `Remove ${name}'s access to “${app}”?`,
  },
  mode: {
    private: "Private",
    privateHint: "Only allowed accounts (and admins) get in",
    closed: "Closed",
    closedHint: "“Temporarily closed” page for everyone except admins",
    access: "Access",
    accessTo: (app) => `Access to ${app}`,
    confirmClose: (app, message) =>
      `Close ${app}? Everyone except admins will see a “temporarily closed” page.${message ? `\n\nMessage shown: “${message}”` : ""}`,
    closedNotice: "Everyone except admins sees a “temporarily closed” page.",
    message: "Message shown (optional)",
    placeholder: "e.g. maintenance in progress, back around 6 pm",
    save: "Save",
  },
};

export default services;
