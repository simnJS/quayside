import type { ReactNode } from "react";

export default {
  noAccess: "Pas d'accès aux fichiers",
  noAccessHint: "Demande à un admin l'accès « Fichiers ».",
  title: "Fichiers",
  subtitle: (host: string) => `Chaque fichier a un lien public sur ${host}, avec un aperçu dans les messageries.`,
  whose: "Fichiers affichés",
  mine: "Les miens",
  everyone: "Tout le monde",
  search: "Rechercher un fichier",
  noMatch: (q: string) => `Aucun fichier pour « ${q} »`,
  error: "Erreur",
  myFiles: "Mes fichiers",
  name: "Nom",
  create: "Créer",
  rename: "Renommer",
  renameTitle: (name: string) => `Renommer « ${name} »`,
  move: "Déplacer",
  moveTitle: (name: string) => `Déplacer « ${name} »`,
  /** Menu « … » d'un fichier ou d'un dossier */
  actionsFor: (name: string) => `Actions pour ${name}`,
  linkUnchanged: "Le lien public ne change pas.",

  /** Envoi */
  upload: "Envoyer",
  drop: "Dépose des fichiers n'importe où sur la page, ou colle une capture.",
  dropHere: "Dépose pour envoyer",
  dropIn: (folder: string) => `Dépose pour envoyer dans « ${folder} »`,
  limit: (max: string) => `Jusqu'à ${max} par fichier.`,
  expiration: "Expiration des prochains envois",
  /** Durée de vie choisie à l'envoi (valeurs envoyées au serveur) */
  expiry: {
    never: "Sans expiration",
    "1h": "Expire dans 1 heure",
    "1d": "Expire dans 1 jour",
    "7d": "Expire dans 7 jours",
    "30d": "Expire dans 30 jours",
  },
  uploads: "Envois",
  hideUploads: "Masquer les envois",
  tooBig: (name: string, max: string) => `${name} est trop gros (${max} au plus)`,
  connectionLost: "Connexion interrompue",
  resume: "Reprendre",
  empty: "Aucun fichier pour l'instant",
  emptyHint: "Envoie un fichier : son lien est prêt à partager dès la fin de l'envoi.",
  emptyFolder: "Aucun fichier dans ce dossier",
  emptyFolderHint: "Envoie des fichiers ici, ou déplaces-en depuis un autre dossier.",

  /** Dossiers */
  path: "Dossier affiché",
  newFolder: "Nouveau dossier",
  fileCount: (n: number) => `${n} fichier${n > 1 ? "s" : ""}`,
  folderCount: (n: number) => `${n} dossier${n > 1 ? "s" : ""}`,
  deleteFolder: "Supprimer le dossier",
  deleteFolderTitle: (name: string) => `Supprimer le dossier « ${name} » ?`,
  /** `parent` : dossier parent, ou null à la racine */
  deleteFolderText: (parent: string | null) => `Son contenu remonte dans ${parent ? `« ${parent} »` : "Mes fichiers"}. Aucun fichier n'est supprimé, les liens restent valides.`,
  /** Dossier actuel dans le choix de destination */
  here: "actuel",

  /** Corbeille */
  trash: "Corbeille",
  trashSummary: (n: number, size: string) => `${n} fichier${n > 1 ? "s" : ""}, ${size}. Effacés au bout de 7 jours.`,
  /** Dates relatives (`timeAgo`) */
  trashDates: (deleted: string, purged: string) => `supprimé ${deleted}, effacé ${purged}`,
  restore: "Restaurer",
  purge: "Effacer définitivement",
  purgeLabel: (name: string) => `Effacer définitivement ${name}`,
  purgeTitle: (name: string) => `Effacer « ${name} » ?`,
  purgeText: "Le fichier est perdu pour de bon.",

  /** Carte d'un fichier */
  openFile: (name: string) => `Ouvrir la page de partage de ${name}`,
  you: "Toi",
  views: (n: number) => `${n} vue${n > 1 ? "s" : ""}`,
  expires: (when: string) => `expire ${when}`,
  copyLink: "Copier le lien",
  copyShareLink: "Copier le lien de partage",
  openShare: "Ouvrir la page de partage",
  download: "Télécharger",
  toGif: "Convertir en GIF",
  delete: "Supprimer",
  deleteTitle: (name: string) => `Supprimer « ${name} » ?`,
  deleteText: "Son lien ne marchera plus. Tu peux le restaurer depuis la corbeille pendant 7 jours.",

  /** Conversion en GIF */
  gif: {
    tooBigForChats: "Au-delà de 10 Mo, une messagerie peut refuser le fichier : partage plutôt le lien",
    redo: "Refaire",
    start: "Début, en secondes",
    here: "Ici",
    hereTitle: "Position actuelle de la vidéo",
    /** `seconds` déjà formaté */
    duration: (seconds: string) => `Durée : ${seconds} s`,
    width: "Largeur",
    fps: "Images par seconde",
    light: "léger",
    recommended: "conseillé",
    heavy: "lourd",
    converting: "Conversion…",
    create: "Convertir",
  },

  /** Jetons d'API */
  tokens: {
    title: "Envoyer depuis d'autres apps",
    description: "Un jeton permet à ShareX, Flameshot ou un raccourci iOS d'envoyer des fichiers en ton nom.",
    namePlaceholder: "ShareX, PC du bureau",
    create: "Nouveau jeton",
    createText: "Nomme-le d'après l'app ou l'appareil qui s'en sert.",
    none: "Aucun jeton.",
    freshTitle: "Ton nouveau jeton",
    freshHint: "Il n'est affiché qu'une fois : copie-le maintenant.",
    sharexHint: "Télécharge ce fichier et double-clique dessus : ShareX est configuré.",
    sharexFile: "Fichier ShareX",
    otherTools: "Autres outils",
    /** `json` : élément `<code>` avec une `key` */
    help: (json: ReactNode) => ["Envoie le fichier en corps brut. La réponse est en JSON : ", json, "."],
    /** Nom d'exemple dans la requête d'envoi */
    exampleFile: "capture.png",
    done: "Terminé",
    usedAgo: (when: string) => `utilisé ${when}`,
    neverUsed: "jamais utilisé",
    revoke: "Révoquer",
    revokeLabel: (label: string) => `Révoquer ${label}`,
    revokeTitle: (label: string) => `Révoquer « ${label} » ?`,
    revokeText: "Les apps qui s'en servent ne pourront plus envoyer de fichiers.",
  },
};
