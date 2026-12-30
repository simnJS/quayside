import type { ReactNode } from "react";

export default {
  noAccess: "Pas d'accès aux fichiers",
  noAccessHint: "Demande à un admin l'accès « Fichiers (CDN) ».",
  title: "Fichiers",
  subtitle: (host: string) => `Liens publics sur ${host}, avec aperçu dans les messageries (images, GIF, vidéos).`,
  onlyMine: "Voir seulement les miens",
  everyone: "Voir les fichiers de tout le monde",
  /** Toast après une copie dans le presse-papiers ; `what` : `link`, `shareLink` ou `token` */
  copied: (what: string) => `${what} copié`,
  link: "Lien",
  shareLink: "Lien de partage",
  token: "Jeton",
  error: "erreur",
  myFiles: "Mes fichiers",
  close: "Fermer",
  rename: "Renommer",

  /** Zone d'envoi */
  drop: "Glisse tes fichiers ici, ou colle une capture (Ctrl+V)",
  dropIn: (folder: string) => ` · dans « ${folder} »`,
  limit: (max: string) => `Jusqu'à ${max} par fichier · envoi par morceaux, repris en cas de coupure`,
  choose: "Choisir des fichiers",
  expiration: "Expiration",
  /** Durée de vie choisie à l'envoi (valeurs envoyées au serveur) */
  expiry: {
    never: "N'expire jamais",
    "1h": "Expire dans 1 h",
    "1d": "Expire dans 1 jour",
    "7d": "Expire dans 7 jours",
    "30d": "Expire dans 30 jours",
  },
  tooBig: (name: string, max: string) => `${name} : trop gros (max ${max})`,
  connectionLost: "connexion interrompue",
  resume: "Reprendre",
  directLink: "Lien direct",
  share: "Partage",
  emptyFolder: "Aucun fichier dans ce dossier.",
  empty: "Aucun fichier pour l'instant.",

  /** Dossiers */
  newFolderName: "Nom du nouveau dossier",
  newFolder: "Nouveau dossier",
  openFolder: (name: string) => `Ouvrir ${name}`,
  fileCount: (n: number) => `${n} fichier${n > 1 ? "s" : ""}`,
  folderCount: (n: number) => `${n} dossier${n > 1 ? "s" : ""}`,
  folderRenamePrompt: "Nouveau nom du dossier",
  move: "Déplacer",
  deleteFolder: "Supprimer le dossier",
  /** `parent` : dossier parent, ou null à la racine */
  deleteFolderConfirm: (name: string, parent: string | null) =>
    `Supprimer le dossier « ${name} » ? Ses fichiers et sous-dossiers remontent dans ${parent ? `« ${parent} »` : "Mes fichiers"} (rien n'est supprimé, les liens restent valides).`,
  moveFolderTitle: (name: string) => `Déplacer le dossier « ${name} »`,
  moveFileTitle: (name: string) => `Déplacer « ${name} »`,
  /** Dossier actuel dans le choix de destination */
  here: "ici",
  linkUnchanged: "Le lien public ne change pas.",

  /** Corbeille */
  trash: "Corbeille",
  trashSummary: (n: number, size: string) =>
    `${n} fichier${n > 1 ? "s" : ""} · ${size} · supprimés définitivement au bout de 7 jours`,
  /** Dates relatives (`timeAgo`) */
  trashDates: (deleted: string, purged: string) => `supprimé ${deleted}, effacé ${purged}`,
  restore: "Restaurer",
  purge: "Supprimer définitivement",
  purgeConfirm: (name: string) => `Supprimer définitivement ${name} ? Impossible de revenir en arrière.`,

  /** Carte d'un fichier */
  expires: (when: string) => `expire ${when}`,
  copyShareLink: "Copier le lien de partage",
  toGif: "Transformer en GIF",
  fileRenamePrompt: "Nouveau nom (le lien ne change pas)",
  moveToFolder: "Déplacer dans un dossier",
  download: "Télécharger",
  delete: "Supprimer",
  deleteConfirm: (name: string) =>
    `Mettre ${name} à la corbeille ? Le lien ne marchera plus, mais tu pourras le restaurer pendant 7 jours.`,

  /** Conversion en GIF */
  gif: {
    tooBigForChats: "au-delà de 10 Mo, une messagerie peut refuser l'envoi direct : partage plutôt le lien",
    copyLink: "Copier le lien du GIF",
    redo: "Refaire",
    start: "Début (s)",
    here: "Ici",
    hereTitle: "Position actuelle de la vidéo",
    /** `seconds` déjà formaté */
    duration: (seconds: string) => `Durée : ${seconds} s (30 s max)`,
    width: "Largeur",
    fps: "Images par seconde",
    light: "léger",
    recommended: "recommandé",
    heavy: "lourd",
    smoothHeavy: "fluide, lourd",
    converting: "Conversion…",
    create: "Créer le GIF",
  },

  /** Jetons d'API */
  tokens: {
    title: "ShareX, Flameshot, raccourci iOS",
    description: "Un jeton d'API envoie des fichiers sans passer par le hub. Il n'est affiché qu'une fois ; révoque-le s'il fuit.",
    namePlaceholder: "Nom (ex. ShareX PC)",
    create: "Nouveau jeton",
    copy: "Copier",
    sharexFile: "Fichier ShareX (.sxcu)",
    /** Noms d'exemple dans la requête d'envoi */
    exampleFile: "fichier.png",
    tokenPlaceholder: "jeton",
    /** `post`, `auth`, `json` : éléments `<code>` avec une `key` */
    help: (post: ReactNode, auth: ReactNode, json: ReactNode) => [
      "ShareX : double-clique le .sxcu. Autres outils : ", post, ", en-tête ", auth, ", fichier en corps brut ; réponse JSON ", json, ".",
    ],
    usedAgo: (when: string) => `utilisé ${when}`,
    neverUsed: "jamais utilisé",
    revokeConfirm: (label: string) => `Révoquer le jeton « ${label} » ?`,
    revoke: "Révoquer",
    none: "Aucun jeton.",
  },
};
