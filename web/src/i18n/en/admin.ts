import type { Messages } from "../fr";

const admin: Messages["admin"] = {
  title: "Administration",
  groups: { access: "Access", server: "Server" },
  tabs: {
    services: "Services",
    users: "Users",
    mail: "Mail",
    lists: "ID lists",
    events: "Sign-ins",
    stacks: "Stacks",
    monitoring: "Monitoring",
  },
};

export default admin;
