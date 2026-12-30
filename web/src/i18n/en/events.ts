import type { Messages } from "../fr";

const events: Messages["events"] = {
  actions: {
    login: "Sign-in",
    login_failed: "Failed",
    logout: "Sign-out",
    authorize: "Opened",
  },
  unknown: "unknown",
  empty: "No events",
};

export default events;
