import type { ReactNode } from "react";
import type { Build } from "@/lib/types";

export default {
  newStack: "Nouvelle stack",
  refresh: "Actualiser",
  start: "Démarrer",
  stop: "Arrêter",
  restart: "Redémarrer",
  deploy: "Déployer",
  undo: "Annuler",
  /** Liste des stacks */
  panel: {
    /** `running` : élément React avec une `key` */
    summary: (stacks: number, running: ReactNode, total: number) => [
      `${stacks} stack${stacks > 1 ? "s" : ""} · `,
      running,
      `/${total} conteneur${total > 1 ? "s" : ""} actif${total > 1 ? "s" : ""}`,
    ],
    deployTitle: "Pull des images + up -d",
    confirmDeploy: (name: string) => `Redéployer ${name} (pull + up -d) ?`,
    restartAllTitle: "Redémarrer tous les conteneurs",
    confirmRestartAll: (name: string) => `Redémarrer tous les conteneurs de ${name} ?`,
    noContainers: "Aucun conteneur",
  },
  /** Page d'une stack : en-tête et conteneurs */
  view: {
    containers: (running: number, total: number) => `${running}/${total} conteneur${total > 1 ? "s" : ""}`,
    critical: "infra critique",
    confirmStopAll: (name: string) => `Arrêter tous les conteneurs de ${name} ?`,
    confirmRestart: (name: string) => `Redémarrer ${name} ?`,
    update: "Mettre à jour",
    updateTitle: "Télécharge les nouvelles images puis relance",
    confirmUpdate: (name: string) => `Mettre à jour les images de ${name} (pull + up -d) ?`,
    delete: "Supprimer la stack",
    /** `app` : stack déployée depuis GitHub (webhook à retirer) */
    confirmDelete: (name: string, app: boolean) =>
      `Supprimer ${name} ?\n\nLes conteneurs sont arrêtés. Le dossier (données, .env) est mis de côté sur le serveur, rien n'est détruit.` +
      (app ? "\nLe webhook GitHub est retiré." : "") +
      "\nLes domaines qu'aucune autre stack n'utilise sont retirés du DNS.\n\nTape le nom de la stack pour confirmer :",
    nameMismatch: "Nom différent : rien n'est supprimé",
    startOne: (service: string) => `Démarrer ${service}`,
    stopOne: (service: string) => `Arrêter ${service}`,
    restartOne: (service: string) => `Redémarrer ${service}`,
    confirmStopOne: (name: string) => `Arrêter ${name} ?`,
    noContainers: "Aucun conteneur (stack arrêtée ?)",
  },
  tabs: { deploys: "Déploiements", console: "Console", logs: "Logs", compose: "compose.yaml", env: "Variables (.env)" },
  logs: {
    allServices: "Tous les services",
    filter: "Filtrer…",
    live: "En direct",
    paused: "En pause",
    lines: (n: number) => `${n} ligne${n > 1 ? "s" : ""}`,
    clear: "Vider l'affichage",
  },
  console: {
    placeholder: (command: string) => `Commande (${command}), ex. list, say Bonjour, whitelist add Pseudo`,
    send: "Envoyer",
  },
  compose: {
    readOnly: "Lecture seule (infra critique) : à modifier en SSH.",
    /** `check`, `up` : éléments React avec une `key` */
    help: (check: ReactNode, up: ReactNode) => [
      "Validé par ",
      check,
      " puis appliqué (",
      up,
      ") ; en cas d'échec l'ancienne version revient. Commit git automatique.",
    ],
    save: "Enregistrer et appliquer",
  },
  env: {
    critical: (n: number) => `Variables de l'infra critique : non affichées dans le hub (${n} variable${n > 1 ? "s" : ""}).`,
    hint: "Valeurs masquées ; l'œil les affiche. Le .env n'est jamais commité.",
    save: "Enregistrer et relancer",
    empty: "(vide)",
    show: (key: string) => `Afficher ${key}`,
    showTitle: "Afficher / modifier",
    readError: "Lecture impossible",
    hide: (key: string) => `Masquer ${key}`,
    remove: (key: string) => `Supprimer ${key}`,
    /** Variable ajoutée, pas encore enregistrée */
    discard: (key: string) => `Retirer ${key}`,
    invalidName: "Nom de variable invalide",
    newKey: "NOUVELLE_VARIABLE",
    newValue: "valeur",
    add: "Ajouter",
  },
  /** Apps GitHub : builds et déploiements */
  deploys: {
    /** Statut d'un build, par valeur écrite par l'agent */
    status: { "en attente": "en attente", "en cours": "en cours", "déployé": "déployé", "échec": "échec" } satisfies Record<Build["status"], string>,
    /** Raison d'un build (texte de l'agent : « création », « manuel », « push de … », « retour arrière vers … ») */
    created: "création",
    manual: "manuel",
    pushBy: (who: string) => `push de ${who}`,
    rollbackTo: (tag: string) => `retour arrière vers ${tag}`,
    loading: "Chargement…",
    liveAt: "en ligne :",
    /** `branch` : élément React avec une `key` */
    autoDeploy: (branch: ReactNode) => ["Auto-deploy à chaque push sur ", branch],
    reinstall: "réinstaller",
    reinstallTitle: "Recrée le webhook GitHub (si supprimé ou en échec)",
    deploying: "Déploiement en cours…",
    deployLatest: "Déployer la dernière version",
    live: "en ligne",
    none: "Aucun déploiement",
    confirmRollback: (tag: string | undefined, message: string | null) => `Remettre en ligne la version ${tag} (« ${message} ») ?`,
    rollback: "Revenir à cette version",
    waiting: "En attente des premières lignes…",
    noLog: "Pas de log",
  },
  /** Création d'une stack */
  form: {
    modes: {
      github: { title: "Depuis un dépôt GitHub", hint: "Build sur le serveur, redéployé à chaque push" },
      image: { title: "Depuis une image Docker", hint: "Compose généré, HTTPS et DNS automatiques" },
      compose: { title: "Coller un compose.yaml", hint: "Pour une stack sur mesure (plusieurs services…)" },
    },
    heading: { github: "Dépôt et adresse", image: "Image et adresse", compose: "compose.yaml" },
    createdIn: (name: string) => `La stack ${name} est créée sur le serveur, démarrée, et commitée dans git.`,
    /** Nom affiché dans la phrase tant qu'il n'est pas saisi */
    pathName: "<nom>",
    name: "Nom",
    nameExample: "monapp",
    repo: "Dépôt (ceux dont tu es admin sur GitHub)",
    change: "changer",
    searchRepo: "Rechercher un dépôt…",
    loadingRepos: "Chargement des dépôts…",
    noRepos: "Aucun dépôt",
    branch: "Branche déployée à chaque push",
    domain: "Domaine (vide = pas exposé sur le web)",
    appPort: "Port de l'app",
    volume: "Données persistantes : chemin dans le conteneur (facultatif, monté sur ./data)",
    image: "Image",
    internalPort: "Port interne",
    composeDomain: "Domaine à créer dans le DNS (facultatif, doit correspondre aux labels Traefik)",
    env: "Variables d'environnement (.env, une par ligne : CLÉ=valeur)",
    discord: "Connexion obligatoire",
    discordHint: "Seuls les admins et les personnes autorisées (onglet Services) y accèdent",
    creating: "Création…",
    createDeploy: "Créer et déployer",
    createStart: "Créer et démarrer",
  },
  /** État Docker abrégé (`dockerStatus()`) */
  docker: {
    duration: (n: number, unit: "second" | "minute" | "hour" | "day" | "week" | "month" | "year") =>
      `${n} ${{ second: "s", minute: "min", hour: "h", day: "j", week: "sem.", month: "mois", year: n > 1 ? "ans" : "an" }[unit]}`,
    /** Par valeur de santé de Docker */
    health: { healthy: "sain", unhealthy: "en échec", "health: starting": "démarrage" } as Record<string, string>,
    up: (since: string) => `depuis ${since}`,
    paused: (since: string) => `en pause · ${since}`,
    exited: (ago: string) => `arrêté il y a ${ago}`,
    code: (code: string) => `code ${code}`,
    restarting: "redémarre en boucle",
    created: "créé, jamais démarré",
    removing: "suppression en cours",
    dead: "mort",
  },
};
