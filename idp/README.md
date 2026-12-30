# idp — serveur d'identité du hub

Crate de l'espace de travail du hub, reprise du dépôt de l'ancien serveur séparé (archivé) le 2026-10-27 : même schéma SQLite, mêmes
routes, mêmes cookies et mêmes clés. Le binaire du hub la sert, sauf s'il est réglé pour un serveur d'identité séparé
(« Installation neuve »). SQLite par rusqlite (une connexion WAL, comme le reste du hub) au lieu de sqlx ; pages HTML,
client Discord, limite de débit et ligne de commande sans askama, oauth2, governor ni clap.

- **Comptes locaux** (identifiant et mot de passe, Argon2id) et **connexion Discord facultative** (OAuth2 amont, PKCE S256 + `state` lié au navigateur) ; un compte peut avoir les deux. Pas d'inscription libre : un compte inconnu ou désactivé est refusé.
- **Premier lancement** : page `/setup` à usage unique, protégée par un jeton, qui crée le premier admin.
- **Permissions par compte** : groupe `admins` (tout) et `app:<slug>` par service ; une app `open_to_all` (le hub) accepte tout compte existant.
- **Fournisseur OIDC** (`https://id.example.com`) : discovery, JWKS (RS256 3072 bits, `kid` = empreinte RFC 7638, rotation automatique tous les 90 jours, ancienne clé publiée 7 jours), code + PKCE (S256 obligatoire pour les clients publics), refresh tokens tournés à chaque usage avec révocation de la famille en cas de réutilisation, userinfo, revoke, end_session.
- **Forward-auth Traefik** sur n'importe quel domaine : session par hôte posée par un ticket à usage unique.
- **Fermeture des sites publics** (mode site, pour le reverse proxy du hub) : même page « fermé », mêmes admins qui passent.
- **API d'admin** (port interne) pour le hub et `scripts/sso.py`, **journal d'audit**.

## Ports

Dans le conteneur `hub`, à côté du hub lui-même (3000) :

| Port | Exposition | Contenu |
|---|---|---|
| 8080 (`IDP_PUBLIC_LISTEN`) | Traefik (`id.example.com` + `PathPrefix(/_id/)` sur tous les hôtes) | écran de connexion, OIDC, retour forward-auth |
| 8081 (`IDP_INTERNAL_LISTEN`) | réseau Docker `proxy` + `127.0.0.1:9091` sur l'hôte, **jamais routé** | `/fa/check` (Traefik, et `?site=1` pour le reverse proxy du hub), `/fa/sites`, `/api/v1/*` (jeton), `/healthz`, et OIDC back-channel (`/token`, `/userinfo`, `/revoke`, `/jwks`, discovery) ; le hub s'y adresse en boucle locale (`IDP_INTERNAL_URL=http://127.0.0.1:8081`) |

## Endpoints publics (émetteur)

`/.well-known/openid-configuration`, `/jwks`, `/authorize`, `/token`, `/userinfo`, `/revoke`, `/logout` (end_session), `/login`, `/login/password`, `/login/password/change`, `/setup`, `/account` (`/account/password`, `/account/discord/link`, `/account/discord/unlink`), `/login/discord`, `/callback/discord` (à déclarer dans le portail Discord), `/fa/start`. Sur un hôte protégé ou un site fermé (`/fa/sites`) : `/_id/callback`, `/_id/logout`, `/_id/lang` ; ailleurs, 404.

Profil recopié de Discord à chaque connexion (scopes `identify email`) :
- nom affiché (`global_name`, sinon pseudo) ;
- avatar `https://cdn.discordapp.com/avatars/<id>/<hash>.png?size=256`, en `.gif` si le hash commence par `a_` ; sans avatar, avatar par défaut `https://cdn.discordapp.com/embed/avatars/<index>.png` ;
- e-mail et `email_verified` (champ `verified` de Discord). S'il n'y a pas d'e-mail côté Discord, l'e-mail connu est gardé.

Claims : `sub` = identifiant stable du compte (voir plus bas). `profile` → `name`, `preferred_username`, `nickname`, `picture`, `groups`, `discord_id` (absent sans Discord). `email` → `email`, `email_verified`, `mailbox` (boîte Stalwart liée, indépendante de l'e-mail Discord : c'est elle que Stalwart utilise). Les jetons d'accès (JWT RS256, `typ` `at+jwt`, 1 h, `aud` = client_id) portent aussi ces claims.

## Comptes

**Identifiant stable** (`users.discord_id`, `sub` OIDC, champ `id` de l'API) : l'ID Discord d'un compte créé depuis
Discord (inchangé), `local-<32 hexa>` pour un compte local. Il ne change jamais, même quand Discord est lié ou délié, et ne
peut pas être pris pour un ID Discord (chiffres seulement). `X-Auth-Discord-Id` et le claim `discord_id` ne portent qu'un
vrai ID Discord : en-tête vide, claim absent pour un compte sans Discord.

**Mots de passe** (`password.rs`)
- Argon2id, 19 Mio, 2 passes, 1 voie. 2 calculs à la fois au plus (38 Mio) et 16 en attente ; au-delà, `503` + `Retry-After`.
- 12 caractères au moins, 256 octets au plus, 5 caractères différents, pas l'identifiant du compte.
- Identifiant inconnu, mauvais mot de passe, compte sans mot de passe, désactivé, mot de passe temporaire expiré : même
  réponse, et un calcul Argon2 dans tous les cas. La raison n'est que dans le journal d'audit.
- Débit : 10/min par IP (rafale 15 ; une IPv6 compte par /64) et 5/min par identifiant tapé (rafale 10), qu'il existe ou
  non. Contrepartie : quelqu'un qui insiste sur un identifiant peut retarder la connexion de son titulaire. Celui qui est
  déjà connecté n'est pas gêné (page `/account` comptée à part), et Discord comme la ligne de commande restent ouverts.
- Changer ou réinitialiser un mot de passe ferme les autres sessions du compte (sites protégés compris) et révoque ses
  refresh tokens. L'heure est donnée par l'API (`sessions_ended_at`) aux apps qui ont leur propre session : le hub refuse
  les siennes ouvertes avant, dans les 15 s.
- **Mot de passe temporaire** (donné par un admin, généré en ligne de commande) : valable 7 jours, à changer à la
  première connexion. Aucune session n'est ouverte avant le changement.

**Discord** : un compte local connecté peut lier un compte Discord depuis `/account`, et le délier, en redonnant son mot
de passe. Le lien n'aboutit que dans la session qui l'a commencé. Un compte Discord qui ouvre déjà un compte ici (même
désactivé) n'est jamais déplacé. Délier est refusé sans mot de passe définitif, et n'existe pas pour un compte créé depuis
Discord. `IDP_PASSWORD_LOGIN=0` laisse Discord seul ; les deux coupés → refus de démarrer.

Formulaires : jeton CSRF (cookie chiffré `__Host-idp_csrf` + champ caché) et `Sec-Fetch-Site`. Nouvel identifiant de
session à chaque connexion.

## Installation neuve

Deux variables suffisent, avec un volume sur `/data` : `PUBLIC_URL` (adresse du hub) et `IDP_ISSUER` (adresse de l'identité).
Le hub fait le reste au démarrage (`server/src/boot.rs`).

**Quel serveur d'identité.** Celui du hub est actif quand `IDP_SECRET_KEY` est défini, comme toujours, et aussi quand rien ne
désigne un serveur séparé : ni `OIDC_CLIENT_ID`, ni `OIDC_CLIENT_SECRET`, ni `IDP_API_TOKEN`, ni `IDP_INTERNAL_URL`, ni
`IDP_API_URL`. Un déploiement existant ne peut pas changer de comportement : le hub refusait de démarrer sans les trois
premières, donc celui qui tourne sans `IDP_SECRET_KEY` les a, et garde son serveur séparé. Avec un serveur séparé, elles
restent obligatoires, ainsi que `SESSION_SECRET`. Une variable vide compte comme absente.

**Secrets.** `IDP_SECRET_KEY` et `SESSION_SECRET` absents sont générés une fois dans `$HUB_DATA_DIR/secrets.json` (600, jamais
dans les journaux). **À sauvegarder avec `idp.db`** : sans lui, les clés de signature sont illisibles. Fichier perdu, abîmé ou
illisible à côté d'une base (ou de ses traces) → refus de démarrer avec l'explication, jamais de nouvelles clés en silence.

**Client du hub.** S'il manque `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` ou `IDP_API_TOKEN`, le hub les obtient de
`provision::ensure_hub` et s'adresse à l'identité en boucle locale. Si tout est défini, rien n'est lu ni créé.

L'environnement l'emporte toujours, variable par variable.

## Premier lancement

Le hub mène de lui-même à la connexion. Sans admin actif, `/login` mène à `/setup`, qui demande un **jeton d'installation** : `IDP_SETUP_TOKEN` s'il est défini,
sinon un jeton aléatoire imprimé dans les journaux du conteneur (`docker logs hub`), différent à chaque démarrage. Un
inconnu qui trouve l'installation en premier ne peut donc rien en faire. Le jeton est mort dès qu'un admin existe, créé ici,
par l'API ou en ligne de commande, et le reste si cet admin est retiré : `IDP_SETUP_TOKEN` ne sert que sur une base qui n'a
jamais eu d'admin ; ensuite, un nouveau jeton aléatoire est imprimé. Une base qui a un admin répond 404 sur `/setup`. Avec
`IDP_PASSWORD_LOGIN=0`, la page demande l'ID Discord du premier admin.

**Base neuve** : une installation neuve crée sa base toute seule. Pour ne jamais remplacer en silence une base perdue (clés
de signature et comptes neufs), le hub écrit `idp.db.exists` à côté de la base à chaque ouverture. Base absente avec ce
témoin (ou un `-wal`/`-journal` orphelin) → refus de démarrer. Un volume non monté emporte aussi le témoin : un
`IDP_API_TOKEN` en `idp_…`, que seule une base existante a pu émettre, fait donc aussi refuser. `IDP_ALLOW_NEW_DB=1` passe
outre. La ligne de commande ne crée jamais de base.

**Client du hub** : `idp::provision::ensure_hub(&state, public_url, client_id)`, que le hub appelle à chaque démarrage, garantit
l'app, le client OIDC du hub (`{public_url}/api/auth/callback`, PKCE obligatoire) et un jeton d'API nommé `hub-auto`, et
renvoie `HubCredentials { client_id, client_secret, api_token }`, les mêmes à chaque appel (scellés en base, table
`hub_credentials`). Un client créé à la main n'est pas touché : `client_secret` vaut alors `None`, garder
`OIDC_CLIENT_SECRET`. Un jeton révoqué ou un secret changé par l'API est remplacé par un neuf.

## Mode d'accès par app (privé / fermé)

Chaque app a un mode, réglable dans l'admin du hub (onglet Services, sélecteur « Privé / Fermé » de l'app) ou par
`PATCH /api/v1/apps/{slug}` `{"mode": "private"|"closed", "closed_message": "…"|null}` :

- `private` (défaut) : seuls les comptes autorisés passent, comme toujours ;
- `closed` : fermé temporairement. Tout le monde voit la page « temporairement fermé » (503, avec le message s'il y en
  a un), **sauf les admins**, qui passent. Un visiteur anonyme a un lien discret « Administrateur ? Se connecter ».
  Côté OIDC : connexion refusée (page fermée, ou `error=temporarily_unavailable` en `prompt=none`), rafraîchissement
  refusé en `503 temporarily_unavailable` **sans révoquer** le jeton (il resservira à la réouverture).

Le mode vit dans la table `app_modes`, créée hors des migrations sqlx (`db::EXTRA_SCHEMA`) : l'ancien binaire rouvre
la base sans la connaître. Pour un site sans verrou, `Catalog::app_for_site(hôte, chemin)` retrouve l'app par son
`launch_url` : c'est le **mode site** du forward-auth (plus bas), qui ferme aussi les sites publics.

## Pages publiques

Connexion (« <service> est privé » quand la connexion vient d'un service), accès refusé (compte connecté, ID Discord ou
identifiant à envoyer, qui contacter : `IDP_CONTACT`), compte non enregistré, fermé temporairement, erreurs : pages distinctes, style
du hub (Geist, thème clair ou sombre selon le système), sans JavaScript. Nom affiché : `SITE_NAME`. **Anglais par défaut** (`HUB_DEFAULT_LANG`), sélecteur EN/FR qui
pose le cookie `__Host-idp_lang` (`/lang` sur l'émetteur, `/_id/lang` sur un hôte protégé). Sur un hôte protégé (page
renvoyée par `/fa/check`), CSS, police et icône viennent de l'émetteur. Aperçu à l'œil :
`APERCU_DIR=… APERCU_ISSUER=… cargo test -p idp --lib apercu -- --ignored`.

## Forward-auth

1. Traefik appelle `http://auth:8081/fa/check` (`auth` = alias du conteneur hub sur le réseau `proxy` ; middleware `sso@docker` déclaré par le conteneur traefik ; sans `trustForwardHeader` : les `X-Forwarded-*` du client ne sont jamais crus).
2. Cookie `__Host-idp_fa` valide pour **cet hôte** + accès à l'app → `200` et en-têtes `X-Auth-User`, `X-Auth-Discord-Id`, `X-Auth-Name`, `X-Auth-Email`, `X-Auth-Groups` (virgules), `X-Auth-Admin`. L'e-mail n'est transmis que s'il est vérifié par Discord (sinon valeur vide).
3. Sinon `302` vers `/fa/start?rd=…` (GET/HEAD) ou `401` (autres méthodes) ; accès refusé → `403`.
4. `/fa/start` vérifie l'accès, crée un ticket (60 s, usage unique, lié à l'hôte) → `https://<hôte>/_id/callback?ticket=…` pose le cookie et revient au chemin d'origine (stocké côté serveur).

L'app est trouvée par (hôte, préfixe de chemin), préfixe le plus long, aligné sur les segments ; hôte ou chemin inconnu → refus.

La décision est `web::forward::verify` (hôte, URI, méthode, mode site, cookies → `Verdict`), indépendante de
Traefik : le hub pourra l'appeler directement le jour où il fera reverse proxy.

En-têtes lus par `/fa/check`, dans les deux modes : `X-Forwarded-Host` (un seul nom d'hôte, port facultatif) et
`X-Forwarded-Uri` (chemin et query d'origine, non décodés) sont **obligatoires** ; `X-Forwarded-Method` (`GET` par défaut)
et `X-Forwarded-Proto` (`https` par défaut) peuvent manquer. Une valeur illisible (vide, répétée ou hors ASCII imprimable :
les accents arrivent encodés, `%C3%A9`) ou un chemin ambigu (`..`, `\`, NUL, `#` non encodé) → `400`, jamais une valeur par
défaut à la place.

IP du client (limite de débit, journal) : le dernier `X-Forwarded-For` (posé par Traefik) ; `CF-Connecting-IP` n'est cru
que si ce saut est une plage Cloudflare (`net.rs`, même liste que le webmail du hub). Avant la fusion, l'en-tête était
cru venant de n'importe qui.

## Mode site : fermer un site public

Traefik ne contrôle que les routes verrouillées (`sso@docker`). Le reverse proxy du hub, qui le remplace, peut aussi
fermer temporairement un **site public** : même page « fermé » (503, message de l'app), même lien « Administrateur ?
Se connecter », et les admins passent. Rien ne change pour Traefik : sans `?site=1`, `/fa/check` se comporte comme avant.

**App d'un site** (`Catalog::app_for_site`) : l'app forward-auth du (hôte, chemin) s'il y en a une, sinon l'app **sans
règle forward-auth** dont le `launch_url` est sur cet hôte (la plus ancienne s'il y en a plusieurs). Une app verrouillée
ne couvre que ses règles : fermer `mail-admin` (`/admin` de `mail.…`, `launch_url` `https://mail.…/admin`) ne ferme
que `/admin`. L'émetteur et ses alias ne sont jamais fermés (les admins ne pourraient plus se connecter).

Contrat pour le reverse proxy (port interne, sans authentification : rien de secret, le port n'est jamais routé) :

1. **`GET http://auth:8081/fa/sites`** → `200` `{"closed": ["blog.example.com", …]}`, `Cache-Control: no-store` : hôtes
   (minuscules, sans port, triés, sans doublon) où une app fermée peut s'appliquer = hôtes des règles forward-auth des
   apps fermées + hôte du `launch_url` des apps fermées sans règle, sans l'émetteur ni ses alias. Calculé sur le
   catalogue en mémoire (aucune requête SQL), à jour dès qu'une app change par l'API : à interroger toutes les quelques
   secondes. En cas d'échec, garder la dernière liste connue.
2. Pour une requête vers un hôte de cette liste, sur une route **sans** `sso` (une route verrouillée garde le contrôle
   normal, qui gère déjà le mode fermé) : **`GET http://auth:8081/fa/check?site=1`** (exactement `site=1`) avec les
   mêmes en-têtes que le forward-auth de Traefik, lus selon les mêmes règles (plus haut) : `X-Forwarded-Host` (tel que
   dans `/fa/sites`, sans point final, port facultatif ; obligatoire, sinon 400), `X-Forwarded-Uri` (chemin et query
   d'origine, non décodés ; obligatoire, sinon 400), `X-Forwarded-Method` (`GET` par défaut), `X-Forwarded-Proto`
   (`http` seulement si c'en était), `X-Forwarded-For` (IP du client en dernier : limite de débit)
   et le `Cookie` du client tel quel (session `__Host-idp_fa`, cookie d'état, langue `__Host-idp_lang`).
   - `200`, corps vide, **aucun en-tête d'identité** : laisser passer (site ouvert pour ce chemin, ou admin avec une
     session forward-auth sur cet hôte). Retirer quand même les `X-Auth-*` venus du client.
   - toute autre réponse (`503` page « fermé » avec `Retry-After`, `400` hôte ou adresse illisible ou ambigu, `429`) :
     la renvoyer telle quelle au client, **Set-Cookie compris** (cookie d'état `__Host-idp_fa_state` posé sur le site pour la connexion des
     admins), comme Traefik le fait pour une réponse non-2xx.
3. **`/_id/*` sur tous les hôtes → `http://auth:8080`** (port public, `Host` d'origine conservé), **avant** le contrôle
   du site (comme le routeur Traefik `idp-return`, priorité 1000) : le retour de connexion des admins
   (`/_id/callback`) et le sélecteur de langue (`/_id/lang`) de la page « fermé » y passent.

Parcours d'un admin : page « fermé » → `https://id.example.com/fa/start?rd=…&s=…` (accepte un site public **seulement**
s'il est fermé ; un compte qui n'est pas admin y voit la page « fermé ») → connexion → ticket →
`https://<site>/_id/callback` → cookie `__Host-idp_fa` de cet hôte → `/fa/check?site=1` répond 200.

**Fermer un site public** (effectif seulement derrière le reverse proxy du hub ; derrière Traefik, la fermeture ne
touche que les routes verrouillées et la connexion OIDC de l'app) :

1. Il faut une app **sans règle forward-auth** dont le `launch_url` est sur l'hôte (une app OIDC, par exemple, en est
   une). S'il n'y en a pas, la créer, sans `forward` (sinon le site deviendrait privé) : `POST /api/v1/apps`
   `{"slug": "blog", "name": "Blog", "launch_url": "https://blog.example.com/"}`. Elle apparaît alors comme carte dans
   le hub pour ceux qui y ont accès (admins, `app:blog`, tout le monde avec `"open_to_all": true`).
2. Fermer : `PATCH /api/v1/apps/blog` `{"mode": "closed", "closed_message": "De retour à 18 h"}` (ou le sélecteur
   « Privé / Fermé » de l'app dans l'admin du hub, onglet Services, qui affiche les apps dont le `launch_url` est sur un
   hôte de la stack). L'hôte apparaît aussitôt dans `/fa/sites`.
3. Rouvrir : `PATCH /api/v1/apps/blog` `{"mode": "private"}`. Le mode `private` d'une app sans règle ne rend pas le
   site privé : il est simplement ouvert. Fermer une app OIDC (le hub, la messagerie…) ferme aussi son site.

## API d'admin (`Authorization: Bearer idp_…`)

| Méthode | Chemin | Effet |
|---|---|---|
| GET | `/api/v1/users` | comptes : `id, discord_id, username, name, email, email_verified, avatar, discord_username, is_active, is_admin, groups, attributes, created_at, last_login, sign_in, sessions_ended_at` |
| POST | `/api/v1/users` | créer un compte local `{username, name?, password?}` → `201` |
| GET/PUT/PATCH/DELETE | `/api/v1/users/{id}` | lire / créer depuis un ID Discord (idempotent, `{name}`) / `{name, is_active, attributes}` / supprimer |
| PUT | `/api/v1/users/{id}/password` | donner ou réinitialiser un mot de passe `{password?}` (corps facultatif) |
| PUT/DELETE | `/api/v1/users/{id}/groups/{admins\|app:slug}` | donner / retirer un accès |
| PUT/DELETE | `/api/v1/users/{id}/mailbox` | lier `{mailbox}` (unique, ajoute `app:mail`) / délier |
| POST | `/api/v1/users/{id}/logout` | ferme toutes les sessions, révoque les refresh tokens |
| GET | `/api/v1/groups` | groupes et membres |
| GET/POST | `/api/v1/apps` | apps / créer `{slug, name, launch_url, description, open_to_all, forward:[{host, path_prefix}]}` |
| GET/PATCH/DELETE | `/api/v1/apps/{slug}` | |
| POST/DELETE | `/api/v1/apps/{slug}/forward` | ajouter `{host, path_prefix}` / retirer (`?host=&path_prefix=`) |
| PUT/DELETE | `/api/v1/apps/{slug}/oidc` | client OIDC `{client_id, public, redirect_uris, redirect_regex, post_logout_redirect_uris, cors_origins, require_pkce}` ; secret renvoyé une seule fois |
| POST | `/api/v1/apps/{slug}/oidc/secret` | nouveau secret |
| POST | `/api/v1/forward/ensure` | `{host, slug, name}` : app forward-auth de l'hôte (réutilisée ou créée) |
| GET | `/api/v1/events?action=login,login_failed&user=&limit=&before=` | journal d'audit |
| POST | `/api/v1/keys/rotate` | nouvelle clé de signature |

`{id}` : identifiant stable du compte, ou l'ID Discord qui lui est lié. `discord_id` garde son nom et sa valeur (= `id`) ;
le vrai ID Discord est dans `sign_in`.

**Moyens de connexion** (`sign_in`) : `{"password": bool, "password_change_required": bool, "discord": bool, "discord_id":
"…"|null}`, ce que le compte possède, que l'instance l'active ou non.

**Mots de passe par l'API** : toujours temporaires (à changer à la première connexion, 7 jours). Sans `password`, il est
généré et renvoyé une seule fois dans `temporary_password`, à côté des champs du compte. `PUT …/password` accepte aussi un
compte créé depuis Discord (il a alors les deux) et ferme toutes ses sessions. Erreurs : `400` identifiant ou mot de passe
refusé, `404` compte inconnu, `409` identifiant pris ou connexion par mot de passe coupée, `503` trop de calculs en cours.

**Dernier admin** : retirer `admins`, désactiver (`is_active: false`) ou supprimer un compte est refusé (`409`, rien n'est
changé) s'il ne reste ensuite aucun autre admin actif pouvant se connecter par un moyen activé ici. Un admin qui n'a que
Discord ne compte donc pas quand Discord est coupé.

**Codes d'erreur** : `{"error": "<texte>", "code": "<code>"}`. Le texte peut changer, pas le code : `last_admin`,
`username_taken`, `invalid_username`, `weak_password`, `password_login_off`, `busy`. Les autres erreurs n'ont pas de `code`.

```
POST /api/v1/users {"username": "alice", "name": "Alice"}
201 {"id": "local-…", "username": "alice", "sign_in": {"password": true, "password_change_required": true, …},
     "temporary_password": "abcde-fghjk-…", …}
```

Actions du journal : `login` (`detail.method` : `password`, `discord`, `setup`), `login_failed`, `reauth_failed`, `password_change`, `setup`, `setup_failed`, `discord_link`, `discord_link_failed`, `discord_unlink`, `logout`, `authorize`, `access_denied`, `code_replay`, `refresh_reuse`, `client_auth_failed`, `admin` (`detail.op`, `detail.by`), `key_rotate`.

## CLI (dans le conteneur du hub)

```
docker exec hub /hub idp user create alice --admin   # compte local ; mot de passe temporaire affiché une seule fois
docker exec hub /hub idp user password alice         # réinitialise : nouveau mot de passe temporaire, sessions fermées
docker exec -i hub /hub idp user password alice --password-stdin < fichier   # mot de passe choisi, définitif
docker exec hub /hub idp user list                   # comptes, groupes, moyens de connexion
docker exec hub /hub idp grant alice admins          # identifiant, ID Discord (compte créé s'il manque) ou id du compte
docker exec hub /hub idp api-token create hub        # jeton affiché une seule fois ; aussi list, revoke <nom>
docker exec hub /hub idp rotate-keys
```

Un mot de passe n'est jamais un argument (visible dans la liste des processus et l'historique du shell) : `--password` est
refusé. `user create` accepte aussi `--name <nom>` et `--password-stdin`.

## Configuration

| Variable | Défaut | |
|---|---|---|
| `IDP_SECRET_KEY` | généré sur une installation neuve | base64, ≥ 32 octets (`openssl rand -base64 48`) : chiffre les cookies et les clés privées en base |
| `IDP_ISSUER` | **obligatoire** | adresse publique de l'identité, `https://id.example.com` |
| `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET` | — | application Discord ; aucune des deux = Discord coupé (pas de bouton, routes en 404), une seule = refus de démarrer |
| `IDP_PASSWORD_LOGIN` | `1` | `0` : pas de connexion par mot de passe (Discord obligatoire) |
| `IDP_SETUP_TOKEN` | aléatoire, imprimé | jeton d'installation choisi (16 caractères au moins) |
| `SITE_NAME` | `Hub` | nom sur les pages, les titres et le realm Basic (60 caractères au plus) |
| `HUB_DEFAULT_LANG` | `en` | langue des pages avant le choix du visiteur : `en` ou `fr` |
| `IDP_HOME_URL` | `PUBLIC_URL`, sinon `/account` de l'émetteur | arrivée d'une connexion sans destination |
| `IDP_ALIAS_HOSTS` | — | hôtes redirigés vers l'émetteur (ex. `auth.example.com`) |
| `IDP_ACCESS_TOKEN_TYP` | `at+jwt` | `JWT` si un service refuse `at+jwt` |
| `IDP_DATABASE_PATH` | `${HUB_DATA_DIR}/idp.db` | SQLite WAL ; créée sur une installation neuve, jamais remplacée si elle a disparu (« Base neuve ») |
| `IDP_ALLOW_NEW_DB` | — | `1` : repartir d'une base vide malgré les traces d'une ancienne |
| `IDP_CONTACT` | « an administrator » / « un administrateur » | qui contacter pour un accès (pages « accès refusé ») |
| `IDP_PUBLIC_LISTEN`, `IDP_INTERNAL_LISTEN` | `0.0.0.0:8080`, `0.0.0.0:8081` | |

Base : mêmes migrations que l'ancien serveur, suivies dans la même table `_sqlx_migrations` (mêmes empreintes SHA-384).
Une base de l'ancien serveur s'ouvre telle quelle, et une base du hub se rouvre par l'ancien binaire (retour arrière).
Les tables ajoutées depuis (`app_modes`, `passwords`, `discord_links`, `link_states`, `hub_credentials`, `idp_meta`) sont hors
migrations (`db::EXTRA_SCHEMA`) : le binaire précédent les ignore. Il lit les comptes locaux mais ne sait pas les connecter.
Prouvé par `tests/compat.rs` sur une base peuplée par la version précédente (`tests/data/idp-2026-12.db`).
Le sel HKDF de `crypto.rs` ne doit jamais changer : clés de signature et cookies deviendraient illisibles.
Une migration inconnue (base plus récente) ou une empreinte différente → refus de démarrer.

## Développement

```
cargo test -p idp     # tests unitaires + intégration (faux Discord local, cas d'attaque)
cargo clippy --all-targets -- -D warnings
```
Livré avec le hub : push sur `main` → CI du hub → image `ghcr.io/<propriétaire>/hub` → `deploy.sh hub`.

## Mesures de la fusion (2026-10-27)

Banc de parité : l'ancienne image du serveur séparé
et le hub fusionné, chacun sur une copie de la base de prod, mêmes options de conteneur (lecture seule, 256 Mio).

- **Parité** : 145 requêtes (discovery, JWKS, CORS, `/login`, `/authorize` et `/token` en erreur, `/userinfo`, `/revoke`,
  `/logout`, `/fa/start`, `/fa/check` sur chaque règle et chemin piégé, `/_id/*`, hôtes alias et inconnus, API d'admin
  avec et sans jeton) : mêmes statuts, mêmes en-têtes, mêmes corps JSON. Seul écart : les blancs du HTML des pages
  (gabarits askama remplacés).
- **RAM** (comme `docker stats`) : au repos, ancien auth 3,3 Mio + hub 2,4 Mio → hub fusionné **3,1 Mio** ; après
  2 000 `/jwks`, 2 000 `/fa/check` et 500 `/api/v1/users` : 5,9 + 2,4 Mio → **4,1 Mio**. Threads : 18 + 15 → **15**.
- **Latence** (une connexion, requêtes alternées entre les deux serveurs) : `/jwks` p50 0,93 → 0,96 ms, discovery
  0,94 → 0,96 ms, `/fa/check` 1,05 → 1,01 ms (bruit de mesure) ; `/api/v1/users` 2,2 → 1,5 ms (une connexion SQLite
  au lieu du pool sqlx).
- **Dépendances** : sqlx, askama, governor, oauth2 retirés ; une seule copie de SQLite dans le binaire.

