export default {
  title: "Boîtes mail",
  description: "Qui lit chaque boîte. Chacun retrouve les siennes dans Mail.",
  search: "Adresse, nom ou alias",
  empty: "Aucune boîte mail pour l'instant",
  emptyHint: "Crée la première : une adresse, et la personne qui s'en sert.",
  noMatch: "Aucune boîte ne correspond",
  /** Types de boîte : titre court (badge de la liste, cartes du formulaire) et ce que ça veut dire */
  kinds: {
    personal: { title: "Perso", description: "À une personne, qui s'y connecte directement et envoie depuis cette adresse." },
    team: { title: "D'équipe", description: "Chacun la lit depuis sa boîte et répond depuis cette adresse." },
    shared: { title: "Partagée", description: "Chacun la lit et la range depuis sa boîte, sans envoyer depuis cette adresse." },
  },
  create: {
    open: "Nouvelle boîte",
    title: "Nouvelle boîte mail",
    sections: { kind: "Type", people: "Qui y a accès", aliases: "Alias" },
    address: "Adresse",
    addressHint: "Tu peux aussi coller une adresse complète.",
    localPlaceholder: "prenom",
    domain: "Domaine",
    noDomains: "Le serveur mail n'a aucun domaine.",
    name: "Nom affiché",
    nameHint: "Vu par les destinataires.",
    status: {
      checking: "Vérification…",
      free: "Disponible",
      box: "Déjà une boîte",
      alias: (by: string) => `Déjà un alias de ${by}`,
      plus: (by: string) => `Arrive déjà dans ${by}, comme sous-adresse`,
      invalid: "Adresse invalide",
      unknownDomain: "Domaine non géré par le serveur mail",
      linked: (name: string) => `Encore liée au compte de ${name} : choisis Perso pour ${name}, ou retire ce lien`,
      linkedMine: (name: string) => `Ancienne adresse de ${name} : la boîte redevient la sienne`,
      sameAsAddress: "C'est l'adresse de la boîte",
      /** Le serveur mail n'a pas répondu : la création revérifie tout */
      unchecked: (error: string) => `Vérification impossible (${error}) : la création revérifiera tout.`,
    },
    localErrors: {
      chars: "Lettres minuscules, chiffres et . _ + - seulement",
      start: "Commence par une lettre ou un chiffre",
      dots: "Pas deux points à la suite",
      end: "Ne finit pas par un point",
      long: "64 caractères au plus",
    },
    /** Aide de la section « Qui y a accès » selon le type */
    peopleHint: {
      personal: "Une seule personne, qui n'a pas encore de boîte perso. Elle s'y connecte directement.",
      team: "Des personnes qui ont déjà leur boîte perso : elles verront celle-ci à côté.",
      shared: "Des personnes qui ont déjà leur boîte perso : elles verront celle-ci à côté.",
    },
    /** Sous le nom d'une personne */
    noBox: "pas encore de boîte perso",
    hasBox: (address: string) => `a déjà ${address}`,
    /** Pourquoi une personne ne peut pas être choisie pour ce type */
    why: {
      hasBox: (address: string) => `A déjà sa boîte perso (${address}) : choisis D'équipe ou Partagée`,
      noBox: "N'a pas encore de boîte perso : crée-la d'abord (type Perso)",
    },
    removePerson: (name: string) => `Retirer ${name}`,
    aliasPlaceholder: "hello",
    addAlias: "Ajouter",
    aliasHint: "Entrée pour l'ajouter. Les alias arrivent dans la même boîte.",
    removeAlias: (alias: string) => `Retirer ${alias}`,
    duplicate: "Déjà dans la liste",
    /** Pourquoi le bouton Créer est grisé */
    blocked: {
      address: "Choisis une adresse disponible.",
      aliases: "Retire les alias indisponibles.",
      people: "Revois les personnes en rouge.",
      owner: "Choisis la personne à qui est cette boîte.",
      pendingAlias: "Alias en cours : Entrée pour l'ajouter, ou efface-le.",
      checking: "Vérification en cours…",
    },
    submit: "Créer la boîte",
    /** `mod` : Ctrl ou ⌘ */
    submitKeys: (mod: string) => `${mod} + Entrée`,
    creating: "Création…",
    cancel: "Annuler",
    done: {
      title: (address: string) => `${address} est prête`,
      another: "Créer une autre",
      close: "Terminé",
    },
  },
  /** Une boîte, dans la liste */
  actionsFor: (address: string) => `Actions pour ${address}`,
  access: "Accès",
  nobody: "Personne",
  homeTitle: (name: string) => `Boîte perso de ${name}`,
  sharedTitle: (name: string) => `${name} la voit à côté de sa boîte`,
  /** Personne ou alias */
  removeLabel: (what: string) => `Retirer ${what}`,
  unassignTitle: (name: string, address: string) => `Retirer à ${name} l'accès à ${address} ?`,
  unassignHome: "C'est sa boîte perso : il ne lui restera plus de boîte à ouvrir dans Mail.",
  unassign: "Retirer l'accès",
  aliases: "Alias",
  alias: "Alias",
  addAlias: "Ajouter",
  newAlias: "Ajouter un alias",
  addAliasTitle: (address: string) => `Nouvel alias de ${address}`,
  /** `domain` : « @example.com » */
  aliasPlaceholder: (domain: string) => `contact${domain}`,
  aliasHint: "Les mails envoyés à cette adresse arrivent dans la même boîte.",
  removeAliasTitle: (alias: string) => `Retirer l'alias ${alias} ?`,
  removeAliasText: "Les mails envoyés à cette adresse seront refusés.",
  removeAlias: "Retirer l'alias",
  deleteBox: "Supprimer la boîte",
  deleteTitle: (address: string) => `Supprimer ${address} ?`,
  /** `people` : noms de ceux qui perdent l'accès */
  deleteText: (people: string[]) =>
    `La boîte et tous ses mails sont supprimés. Une sauvegarde est gardée sur le serveur.${people.length ? `\n\nPerdent l'accès : ${people.join(", ")}.` : ""}`,
  deleteType: "Tape l'adresse pour confirmer",
};
