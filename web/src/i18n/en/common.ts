import type { Messages } from "../fr";

const common: Messages["common"] = {
  never: "never",
  unknown: "unknown",
  units: ["B", "KB", "MB", "GB", "TB"],
  copy: "Copy",
  copied: "Copied",
  save: "Save",
  cancel: "Cancel",
  close: "Close",
  clear: "Clear",
  refresh: "Refresh",
  optional: "optional",
  retry: "Try again",
  serverError: (status) => `Server error (${status})`,
};

export default common;
