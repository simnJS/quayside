export default {
  description: "Liste d'IDs gardée dans le .env d'une stack. La stack redémarre à chaque modification (quelques secondes).",
  open: (label: string) => `Ouvrir ${label}`,
  pickUser: "Choisir un utilisateur…",
  add: "Ajouter",
  noHubAccount: "Pas de compte hub",
  remove: "Retirer",
  confirmRemove: (who: string, label: string) => `Retirer ${who} de la liste « ${label} » ?`,
  empty: "Liste vide",
};
