import type { Messages } from "../fr";

const events: Messages["events"] = {
  title: "Sign-ins",
  description: "The latest sign-ins, refusals and services opened.",
  filter: "Filter events",
  filters: { all: "All", login: "Sign-ins", login_failed: "Refused", authorize: "Opened" },
  columns: { user: "User", event: "Event", from: "From", when: "When" },
  actions: {
    login: "Sign-in",
    login_failed: "Refused",
    logout: "Sign-out",
    authorize: "Opened",
  },
  unknown: "unknown",
  empty: "No events",
};

export default events;
