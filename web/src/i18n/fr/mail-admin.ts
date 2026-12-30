export default {
  title: "Boîtes mail",
  description: "Pour chaque boîte, choisis qui y a accès. Chacun la retrouve dans le webmail après sa connexion.",
  /** Résumé au-dessus de la liste */
  count: (boxes: number, domains: number) =>
    `${boxes} boîte${boxes > 1 ? "s" : ""} · ${domains} domaine${domains > 1 ? "s" : ""}`,
  /** Types de boîte : titre court (badge de la liste, cartes du formulaire) et ce que ça veut dire */
  kinds: {
    personal: { title: "Perso", description: "À une personne, qui s'y connecte directement et envoie depuis cette adresse." },
    team: { title: "D'équipe", description: "Chacun la lit depuis sa boîte et répond depuis cette adresse." },
    shared: { title: "Partagée", description: "Chacun la lit et la range depuis sa boîte, sans envoyer depuis cette adresse." },
  },
  create: {
    open: "Nouvelle boîte",
    /** Raccourci clavier du bouton */
    shortcut: "Raccourci : N",
    title: "Nouvelle boîte mail",
    subtitle: "Adresse, type et accès : tout est vérifié pendant que tu tapes.",
    close: "Fermer",
    sections: { address: "Adresse", kind: "Type", people: "Qui y a accès", aliases: "Alias" },
    optional: "facultatif",
    local: "Partie avant le @",
    localPlaceholder: "prenom",
    domain: "Domaine",
    noDomains: "Le serveur mail n'a aucun domaine.",
    name: "Nom affiché",
    /** `fallback` : nom utilisé si le champ reste vide */
    nameHint: (fallback: string) => `Vu par les destinataires. Vide : « ${fallback} ».`,
    status: {
      checking: "Vérification…",
      free: "Disponible",
      box: "Déjà une boîte",
      alias: (by: string) => `Déjà un alias de ${by}`,
      plus: (by: string) => `Arrive déjà dans ${by} (sous-adresse)`,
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
    search: "Rechercher un compte…",
    /** Sous le nom d'une personne */
    noBox: "pas encore de boîte perso",
    hasBox: (address: string) => `a déjà ${address}`,
    newId: "Nouvel ID Discord",
    noMatch: "Aucun compte ne correspond.",
    nobody: "Personne pour l'instant : tu pourras choisir plus tard depuis la liste.",
    /** Pourquoi une personne ne peut pas être choisie pour ce type */
    why: {
      hasBox: (address: string) => `A déjà sa boîte perso (${address}) : choisis D'équipe ou Partagée`,
      noBox: "N'a pas encore de boîte perso : crée-la d'abord (type Perso)",
    },
    removePerson: (name: string) => `Retirer ${name}`,
    aliasPlaceholder: "hello",
    addAlias: "Ajouter",
    aliasHint: "Entrée pour l'ajouter. Les alias arrivent dans la même boîte.",
    /** Suggestions d'alias : même partie locale sur les autres domaines */
    sameName: "Même nom ailleurs :",
    removeAlias: (alias: string) => `Retirer ${alias}`,
    duplicate: "Déjà dans la liste",
    /** Résumé de l'aperçu */
    summary: {
      aliases: (n: number) => (n === 0 ? "sans alias" : `${n} alias`),
      people: (n: number) => (n === 0 ? "personne pour l'instant" : n === 1 ? "1 personne" : `${n} personnes`),
    },
    keys: { close: "fermer", create: "créer", nav: "changer" },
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
    creating: "Création…",
    cancel: "Annuler",
    done: {
      title: (address: string) => `${address} est prête`,
      another: "Créer une autre",
      close: "Terminé",
    },
  },
  deleteLabel: (address: string) => `Supprimer ${address}`,
  deleteBox: "Supprimer la boîte",
  /** `people` : noms de ceux qui perdent l'accès */
  deletePrompt: (address: string, people: string[]) =>
    `Supprimer ${address} et tous ses mails ?\nUne sauvegarde est gardée sur le serveur.` +
    (people.length ? `\nAccès retiré à : ${people.join(", ")}` : "") +
    `\n\nTape l'adresse pour confirmer :`,
  addressMismatch: "Adresse différente : rien n'est supprimé",
  access: "Accès :",
  homeTitle: (name: string) => `${name} arrive directement dans cette boîte en se connectant`,
  sharedTitle: (name: string) => `${name} la voit dans son webmail`,
  /** Personne ou alias */
  removeLabel: (what: string) => `Retirer ${what}`,
  confirmUnassign: (address: string, name: string) => `Retirer l'accès à ${address} pour ${name} ?`,
  nobody: "personne",
  confirmRemoveAlias: (alias: string) => `Retirer l'alias ${alias} ?`,
  addAlias: "+ alias",
};
