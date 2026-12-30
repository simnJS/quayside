export default {
  never: "jamais",
  unknown: "inconnu",
  /** Unités de `bytes()` */
  units: ["o", "Ko", "Mo", "Go", "To"],
  copy: "Copier",
  copied: "Copié",
  save: "Enregistrer",
  cancel: "Annuler",
  close: "Fermer",
  clear: "Effacer",
  refresh: "Actualiser",
  optional: "facultatif",
  retry: "Réessayer",
  /** Réponse d'erreur sans message du serveur */
  serverError: (status: number) => `Erreur serveur (${status})`,
};
