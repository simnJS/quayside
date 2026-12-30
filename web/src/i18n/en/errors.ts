import type { Messages } from "../fr";

const errors: Messages["errors"] = {
  notFound: "Page not found",
  notFoundHint: "The address is wrong, or the page no longer exists.",
  backHome: (site) => `Back to ${site}`,
  notFoundTitle: "404: page not found",
  loadFailed: "This page could not be loaded",
  server: "The server ran into an error.",
  serverDetail: "The host agent or the identity server is not answering.",
};

export default errors;
