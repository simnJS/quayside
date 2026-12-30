export default {
  never: "jamais",
  unknown: "inconnu",
  /** Unités de `bytes()` */
  units: ["o", "Ko", "Mo", "Go", "To"],
  copy: "Copier",
  retry: "Réessayer",
  /** Réponse d'erreur sans message du serveur */
  serverError: (status: number) => `Erreur serveur (${status})`,
};
