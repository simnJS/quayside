export default {
  title: "Listes d'IDs",
  description: "Des ID Discord gardés dans le .env d'une stack. Chaque modification la redémarre, quelques secondes.",
  count: (n: number) => `${n} ID`,
  open: "Ouvrir",
  pickUser: "Choisir un compte ou un ID Discord",
  add: "Ajouter",
  noHubAccount: "Pas de compte ici",
  empty: "Liste vide",
  remove: (who: string) => `Retirer ${who}`,
  removeTitle: (who: string, list: string) => `Retirer ${who} de « ${list} » ?`,
  restarts: "La stack redémarre, quelques secondes.",
  removeAction: "Retirer",
};
