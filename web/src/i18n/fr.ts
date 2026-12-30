// Textes en français, langue de référence. Leur type (`Messages`) s'impose à en.ts : une clé manquante ou en trop y est
// une erreur TypeScript. Un texte qui contient des valeurs est une fonction.
import common from "./fr/common";
import header from "./fr/header";
import login from "./fr/login";
import errors from "./fr/errors";
import home from "./fr/home";
import admin from "./fr/admin";
import services from "./fr/services";
import users from "./fr/users";
import mailAdmin from "./fr/mail-admin";
import lists from "./fr/lists";
import stacks from "./fr/stacks";
import monitoring from "./fr/monitoring";
import events from "./fr/events";
import files from "./fr/files";

const fr = { common, header, login, errors, home, admin, services, users, mailAdmin, lists, stacks, monitoring, events, files };

export default fr;
export type Messages = typeof fr;
