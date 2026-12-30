export default {
  /** Protection d'un routeur Traefik, par `RouterState` */
  states: {
    discord: "Compte requis",
    oidc: "Connexion native",
    exception: "Public (exception)",
    basic: "Mot de passe",
    public: "Public",
  },
  filters: { all: "Tous", discord: "Protégés", public: "Publics" },
  services: "Services",
  protected: "Protégés",
  admins: "Admins (accès à tout)",
  search: "Service, domaine…",
  critical: "infra critique",
  noHttp: "Pas d'exposition HTTP (Traefik).",
  lock: {
    remove: "Ne plus demander de compte",
    enable: "Demander un compte",
    /** `target` : domaines et chemins du routeur */
    confirmRemove: (target: string) => `Ne plus demander de compte pour ${target} ? Le service deviendra public.`,
    title: "Demander un compte pour ouvrir ce service",
    hint: "Seuls les admins et les comptes autorisés (à droite) pourront ouvrir le service. La stack est recréée et le changement est commité dans git.",
    paths: "Chemins publics facultatifs : /api/webhook, /health",
    cancel: "Annuler",
    submit: "Activer",
  },
  access: {
    unmanaged: "Pas d'accès géré par le hub pour ce service.",
    noApp: "Aucune app : pas de contrôle d'accès. Active le verrou à gauche pour en créer une.",
    adminsAll: "Les admins ont accès à tout.",
    adminsOnly: "Admins seulement",
    remove: (name: string) => `Retirer ${name}`,
    confirmRevoke: (app: string, name: string) => `Retirer l'accès « ${app} » à ${name} ?`,
  },
  /** Mode d'accès d'une app : privé ou fermé temporairement */
  mode: {
    private: "Privé",
    privateHint: "Seuls les comptes autorisés (et les admins) passent",
    closed: "Fermé",
    closedHint: "Page « temporairement fermé » pour tout le monde, sauf les admins",
    access: "Accès",
    accessTo: (app: string) => `Accès à ${app}`,
    confirmClose: (app: string, message: string | null) =>
      `Fermer ${app} ? Tout le monde verra une page « temporairement fermé », sauf les admins.${message ? `\n\nMessage affiché : « ${message} »` : ""}`,
    closedNotice: "Tout le monde voit une page « temporairement fermé », sauf les admins.",
    message: "Message affiché (facultatif)",
    placeholder: "Ex. : maintenance en cours, retour vers 18 h",
    save: "Enregistrer",
  },
};
