import type { Messages } from "../fr";

const lists: Messages["lists"] = {
  title: "ID lists",
  description: "Discord IDs kept in a stack's .env. Every change restarts it, for a few seconds.",
  count: (n) => `${n} ID${n === 1 ? "" : "s"}`,
  open: "Open",
  pickUser: "Choose an account or a Discord ID",
  add: "Add",
  noHubAccount: "No account here",
  empty: "Empty list",
  remove: (who) => `Remove ${who}`,
  removeTitle: (who, list) => `Remove ${who} from “${list}”?`,
  restarts: "The stack restarts, for a few seconds.",
  removeAction: "Remove",
};

export default lists;
