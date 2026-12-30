import type { Messages } from "../fr";

const lists: Messages["lists"] = {
  description: "ID list kept in a stack's .env. The stack restarts on every change (a few seconds).",
  open: (label) => `Open ${label}`,
  pickUser: "Choose a user…",
  add: "Add",
  noHubAccount: "No hub account",
  remove: "Remove",
  confirmRemove: (who, label) => `Remove ${who} from the “${label}” list?`,
  empty: "Empty list",
};

export default lists;
