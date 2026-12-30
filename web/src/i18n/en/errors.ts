import type { Messages } from "../fr";

const errors: Messages["errors"] = {
  notFound: "This page could not be found.",
  notFoundTitle: "404: This page could not be found.",
  loadFailed: "This page could not be loaded",
  server: "Server-side error.",
  serverDetail: "Server-side error (host agent or identity server unreachable).",
};

export default errors;
