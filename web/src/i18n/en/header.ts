import type { Messages } from "../fr";

const header: Messages["header"] = {
  sections: "Sections",
  services: "Services",
  mail: "Mail",
  files: "Files",
  admin: "Admin",
  menu: (name) => `Account of ${name}`,
  account: "My account",
  copyId: "Copy my Discord ID",
  theme: "Theme",
  themes: { system: "System", light: "Light", dark: "Dark" },
  language: "Language",
  logout: "Sign out",
};

export default header;
