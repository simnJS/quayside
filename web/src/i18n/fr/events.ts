export default {
  title: "Connexions",
  description: "Les dernières connexions, les refus et les services ouverts.",
  filter: "Filtrer les événements",
  filters: { all: "Tout", login: "Connexions", login_failed: "Refus", authorize: "Ouvertures" },
  columns: { user: "Utilisateur", event: "Événement", from: "Depuis", when: "Quand" },
  /** Libellé de chaque action du journal (valeur `action` du serveur) */
  actions: {
    login: "Connexion",
    login_failed: "Refusé",
    logout: "Déconnexion",
    authorize: "Ouverture",
  },
  unknown: "inconnu",
  empty: "Aucun événement",
};
