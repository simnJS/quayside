//! L'agent entier, par son socket : le vrai binaire, lancé sur un dossier temporaire avec de fausses commandes
//! `docker`, `git`, `gh` et `runuser` (qui notent leurs arguments) et une fausse API Docker. Ni root, ni Docker, ni
//! réseau : chaque test choisit ce que « sa » machine possède.

use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOKEN: &str = "test-token";

/// Held while a stand-in script is written and while an agent is started. Tests run in parallel: a process forked during
/// the write inherits the open file until its own exec, and running the script then fails ("Text file busy").
static WRITE_OR_SPAWN: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn write_or_spawn() -> std::sync::MutexGuard<'static, ()> {
    WRITE_OR_SPAWN.lock().unwrap_or_else(|e| e.into_inner())
}

/// Une machine : dossiers, commandes présentes, réglages de l'agent.
struct Machine {
    dir: tempfile::TempDir,
    env: Vec<(String, String)>,
}

struct Agent {
    child: Child,
    m: Machine,
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

impl Machine {
    /// Machine minimale : Docker seulement, un dossier de stacks avec celle du hub (et son jeton).
    fn new() -> Machine {
        let m = Machine { dir: tempfile::tempdir().unwrap(), env: Vec::new() };
        for d in ["bin", "root/stacks"] {
            std::fs::create_dir_all(m.path(d)).unwrap();
        }
        m.stack("hub", "services: {}\n", &format!("HUB_AGENT_TOKEN={TOKEN}\n"));
        // `config` échoue sur un compose « BROKEN », `up` sur un compose « NOUP »
        m.command(
            "docker",
            r#"case "$*" in
  *"config --format json"*) echo "{\"name\": \"$(/usr/bin/basename "$PWD")\", \"services\": {\"app\": {}}}" ;;
  *"config -q"*) for f in compose.yaml .hub-compose.tmp.yaml; do
      if [ -f "$f" ] && /bin/grep -q BROKEN "$f"; then echo "invalid compose" >&2; exit 1; fi; done ;;
  *" up "*) if /bin/grep -q NOUP compose.yaml; then echo "cannot start" >&2; exit 1; fi ;;
  *"compose ps"*) echo running ;;
esac"#,
        );
        m.command("runuser", "shift 3\nexec \"$@\"");
        m
    }

    /// Avec un dépôt git et `git`.
    fn with_git(self) -> Machine {
        std::fs::create_dir(self.path("root/.git")).unwrap();
        self.command(
            "git",
            r#"case "$*" in
  *"status --porcelain"*) echo " M x" ;;
  *ls-files*) echo stacks/demo/compose.yaml ;;
  *rev-parse*) echo 0123456789abcdef0123456789abcdef01234567 ;;
  *"log -1"*) printf 'Premier commit\037Ann\n' ;;
esac"#,
        );
        self
    }

    /// Avec `gh` : un dépôt example/app dont le compte est admin ; le clone échoue pour la branche « absente ». Le projet
    /// cloné a un Dockerfile, et ce que crée le fichier `project` (commandes sh, lancées dans le clone), s'il existe.
    fn with_gh(self) -> Machine {
        self.command(
            "gh",
            r#"case "$*" in
  *user/repos*) printf 'example/app\ttrue\tmain\t2026-10-01T00:00:00Z\n' ;;
  *"-X POST"*) /bin/cat >> "${0%/*}/../hook.json" ;;
  *hooks*) echo '[{"id": 7, "config": {"url": "https://hub.example.com/api/hooks/github/web"}}, {"id": 8, "config": {}}]' ;;
  *"--branch absente"*) echo "branch not found" >&2; exit 1 ;;
  *"repo clone"*) /bin/mkdir -p "$4" && echo "FROM scratch" > "$4/Dockerfile"
    if [ -f "${0%/*}/../project" ]; then cd "$4" && . "${0%/*}/../project"; fi ;;
esac"#,
        );
        self
    }

    fn set(mut self, k: &str, v: impl Into<String>) -> Machine {
        self.env.push((k.into(), v.into()));
        self
    }

    fn path(&self, p: &str) -> PathBuf {
        self.dir.path().join(p)
    }

    fn text(&self, p: &str) -> String {
        std::fs::read_to_string(self.path(p)).unwrap_or_default()
    }

    fn write(&self, p: &str, text: &str) {
        std::fs::write(self.path(p), text).unwrap();
    }

    fn script(&self, p: &str, body: &str) {
        let _guard = write_or_spawn();
        self.write(p, &format!("#!/bin/sh\n{body}\n"));
        std::fs::set_permissions(self.path(p), std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Fausse commande : note « nom arguments » dans `calls`, puis exécute `body`.
    fn command(&self, name: &str, body: &str) {
        self.script(&format!("bin/{name}"), &format!("echo \"{name} $*\" >> \"{}\"\n{body}", self.path("calls").display()));
    }

    fn stack(&self, name: &str, compose: &str, env: &str) {
        std::fs::create_dir_all(self.path(&format!("root/stacks/{name}"))).unwrap();
        self.write(&format!("root/stacks/{name}/compose.yaml"), compose);
        self.write(&format!("root/stacks/{name}/.env"), env);
    }

    fn process(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_hub-agent"));
        c.env_clear()
            .env("PATH", self.path("bin"))
            .env("DOCKER_HOST", format!("unix://{}", self.path("docker.sock").display()))
            .env("HUB_AGENT_SOCKET", self.path("agent.sock"))
            .env("HUB_AGENT_ROOT", self.path("root"))
            .env("HUB_AGENT_BUILDS_DIR", self.path("builds"))
            .env("HUB_AGENT_STATE_DIR", self.path("state"))
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .arg("--no-metrics")
            .stdin(Stdio::null());
        c
    }

    /// Fausse API Docker : aucun conteneur, flux d'événements muet.
    fn docker_api(&self) {
        use axum::http::{StatusCode, Uri};
        use axum::response::IntoResponse;
        let app = axum::Router::new().fallback(|uri: Uri| async move {
            match uri.path() {
                p if p.ends_with("/containers/json") => axum::Json(json!([])).into_response(),
                p if p.ends_with("/events") => std::future::pending().await,
                _ => (StatusCode::NOT_FOUND, axum::Json(json!({ "message": "No such container" }))).into_response(),
            }
        });
        let listener = tokio::net::UnixListener::bind(self.path("docker.sock")).unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
    }

    async fn start(self) -> Agent {
        self.docker_api();
        let log = std::fs::File::create(self.path("log")).unwrap();
        let child = {
            let _guard = write_or_spawn();
            self.process().stdout(log.try_clone().unwrap()).stderr(log).spawn().unwrap()
        };
        let a = Agent { child, m: self };
        let t = Instant::now();
        while !a.m.text("log").contains("listening on") {
            assert!(t.elapsed() < Duration::from_secs(20), "agent pas démarré :\n{}", a.m.text("log"));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        a
    }
}

impl Agent {
    /// Sans `Accept-Language`, comme un hub plus ancien
    async fn http(&self, method: &str, token: &str, body: &str) -> (u16, Value) {
        self.http_in("", method, token, body).await
    }

    async fn http_in(&self, lang: &str, method: &str, token: &str, body: &str) -> (u16, Value) {
        let mut s = tokio::net::UnixStream::connect(self.m.path("agent.sock")).await.unwrap();
        let lang = if lang.is_empty() { String::new() } else { format!("Accept-Language: {lang}\r\n") };
        let req = format!(
            "{method} / HTTP/1.1\r\nHost: agent\r\n{lang}Authorization: Bearer {token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        let (head, body) = out.split_once("\r\n\r\n").unwrap();
        (head.split(' ').nth(1).unwrap().parse().unwrap(), serde_json::from_str(body).unwrap())
    }

    async fn call(&self, op: &str, args: Value) -> (u16, Value) {
        self.http("POST", TOKEN, &json!({ "op": op, "args": args }).to_string()).await
    }

    async fn call_in(&self, lang: &str, op: &str, args: Value) -> (u16, Value) {
        self.http_in(lang, "POST", TOKEN, &json!({ "op": op, "args": args }).to_string()).await
    }

    async fn ok(&self, op: &str, args: Value) -> Value {
        let (status, body) = self.call(op, args.clone()).await;
        assert_eq!(status, 200, "{op} {args} : {body}");
        body
    }

    async fn err(&self, op: &str, args: Value) -> String {
        let (status, body) = self.call(op, args.clone()).await;
        assert_eq!(status, 400, "{op} {args} : {body}");
        body["error"].as_str().unwrap().to_string()
    }
}

#[tokio::test]
async fn protocole() {
    let a = Machine::new().start().await;
    assert_eq!(a.http("POST", "faux", "{}").await, (401, json!({ "error": "non autorisé", "code": "unauthorized" })));
    assert_eq!(a.http("GET", TOKEN, "").await.0, 501);
    assert_eq!(a.http("POST", TOKEN, "{pas du json").await.0, 400);
    assert_eq!(a.http("POST", TOKEN, "[]").await.0, 400);
    assert_eq!(a.http("POST", TOKEN, "{}").await, (404, json!({ "error": "opération inconnue", "code": "unknown_operation" })));
    assert_eq!(a.call("op_inconnue", json!({})).await.0, 404);
    assert_eq!(a.call("site_admins", json!({})).await.0, 404);
    // Jeton relu à chaque requête
    a.m.write("root/stacks/hub/.env", "HUB_AGENT_TOKEN=nouveau\n");
    assert_eq!(a.http("POST", TOKEN, "{}").await.0, 401);
    assert_eq!(a.http("POST", "nouveau", "{}").await.0, 404);
    std::fs::remove_file(a.m.path("root/stacks/hub/.env")).unwrap();
    assert_eq!(a.http("POST", "", "{}").await.0, 401);
}

/// Un même refus en anglais, en français et sans l'en-tête (hub plus ancien : français, malgré le réglage) ; le code ne
/// dépend pas de la langue.
#[tokio::test]
async fn langue_de_la_requete() {
    let m = Machine::new().set("HUB_DEFAULT_LANG", "en");
    m.stack("web", "services: {}\n", "A=1\n");
    let a = m.start().await;
    for (op, args, code, fr, en) in [
        ("stack_detail", json!({ "stack": "absente" }), "unknown_stack", "stack inconnue", "unknown stack"),
        ("app_webhook", json!({ "name": "web", "body": "", "signature": "", "event": "" }), "unknown_app", "inconnu", "unknown"),
        ("stack_env_reveal", json!({ "stack": "web", "key": "B" }), "unknown_variable", "variable inconnue", "unknown variable"),
        (
            "stack_action",
            json!({ "stack": "hub", "action": "stop" }),
            "critical_stack",
            "hub : action interdite depuis le hub (infra critique)",
            "hub: action not allowed from the hub (critical stack)",
        ),
        ("stack_create", json!({ "name": "web" }), "stack_exists", "cette stack existe déjà", "this stack already exists"),
        (
            "mail_list",
            json!({}),
            "mail_unavailable",
            "Stalwart indisponible : pas de conteneur « stalwart » sur ce serveur",
            "Stalwart unavailable: no container named “stalwart” on this server",
        ),
        (
            "stack_detail",
            json!({}),
            "invalid_arguments",
            "op_stack_detail() missing 1 required positional argument: 'stack'",
            "op_stack_detail() missing 1 required positional argument: 'stack'",
        ),
    ] {
        for (lang, text) in [("en", en), ("fr", fr), ("", fr)] {
            let r = a.call_in(lang, op, args.clone()).await;
            assert_eq!(r, (400, json!({ "error": text, "code": code })), "{op} {lang:?}");
        }
    }
    let r = a.http_in("en", "POST", "faux", "{}").await;
    assert_eq!(r, (401, json!({ "error": "unauthorized", "code": "unauthorized" })));
    let r = a.http_in("en", "POST", TOKEN, "{}").await;
    assert_eq!(r, (404, json!({ "error": "unknown operation", "code": "unknown_operation" })));
}

/// En anglais : textes de la réponse, commits et journal du build ; les valeurs (statut, raison) ne changent pas.
#[tokio::test]
async fn app_en_anglais() {
    let m = Machine::new().with_git().with_gh().set("HUB_DEFAULT_LANG", "fr");
    m.command("docker", "[ -n \"$HUB_DEFAULT_LANG\" ] && echo leaked >> \"${0%/*}/../leak\"\ncase \"$*\" in *\"compose ps\"*) echo running ;; esac");
    let a = m.start().await;
    let (_, r) = a.call_in("en", "app_create", json!({ "name": "web", "repo": "example/app", "branch": "main" })).await;
    let webhook = "failed (the hub's public address is not configured (the agent's HUB_AGENT_PUBLIC_URL))";
    assert_eq!(r, json!({ "ok": true, "name": "web", "webhook": webhook, "webhookOk": false }));
    let d = wait_build(&a, "déployé").await;
    assert_eq!(d["builds"][0]["reason"], "création");
    let args = json!({ "name": "web", "build_id": d["builds"][0]["id"] });
    let text = a.ok("app_build_log", args).await["text"].as_str().unwrap().to_string();
    for line in
        ["Cloning example/app (branch main)", "Commit 0123456789ab: Premier commit", "Starting the new version", "Deployed ✔"]
    {
        assert!(text.contains(line), "{line} :\n{text}");
    }
    let calls = a.m.text("calls");
    assert!(calls.contains("hub: new app web (example/app@main)") && calls.contains("hub: deployment of web 0123456789ab"));
    assert!(a.m.text("root/stacks/web/compose.yaml").starts_with("# web, app deployed from GitHub by the hub (see app.json)\n"));
    // Le réglage de l'agent n'arrive pas dans les commandes lancées (`docker compose` le préférerait au .env d'une stack)
    assert_eq!(a.m.text("leak"), "");
}

#[tokio::test]
async fn refus_avant_toute_action() {
    let m = Machine::new().set("HUB_AGENT_CRITICAL_STACKS", "edge");
    m.stack("edge", "services: {}\n", "SECRET=x\n");
    m.stack("web", "services:\n  app:\n    labels:\n      - traefik.http.routers.web.rule=Host(`web.example.com`)\n", "A=1\n");
    let a = m.start().await;
    for (op, args, message) in [
        ("stack_detail", json!({ "stack": "../etc" }), "stack inconnue"),
        ("stack_detail", json!({ "stack": "absente" }), "stack inconnue"),
        ("stack_detail", json!({}), "op_stack_detail() missing 1 required positional argument: 'stack'"),
        ("stack_detail", json!({ "stack": "web", "foo": 1 }), "op_stack_detail() got an unexpected keyword argument 'foo'"),
        ("stack_logs", json!({ "stack": "web", "since": "hier" }), "date invalide"),
        ("stack_logs", json!({ "stack": "web", "service": "-x" }), "service invalide"),
        ("stack_env_reveal", json!({ "stack": "web", "key": "B" }), "variable inconnue"),
        (
            "stack_env_reveal",
            json!({ "stack": "edge", "key": "SECRET" }),
            "secrets de l'infra critique non affichables depuis le hub",
        ),
        // La stack du hub reste critique même absente de la liste, et n'est jamais redémarrée
        (
            "stack_env_reveal",
            json!({ "stack": "hub", "key": "HUB_AGENT_TOKEN" }),
            "secrets de l'infra critique non affichables depuis le hub",
        ),
        ("stack_action", json!({ "stack": "hub", "action": "restart" }), "hub : action interdite depuis le hub (infra critique)"),
        ("stack_action", json!({ "stack": "edge", "action": "stop" }), "edge : action interdite depuis le hub (infra critique)"),
        ("stack_action", json!({ "stack": "web", "action": "rm" }), "action inconnue"),
        (
            "stack_save",
            json!({ "stack": "edge", "compose": "x" }),
            "edge : modification interdite depuis le hub (infra critique)",
        ),
        ("stack_save", json!({ "stack": "web", "env": { "X": "a\nb" } }), "X : valeur sur une seule ligne"),
        ("stack_delete", json!({ "stack": "edge" }), "edge : suppression interdite depuis le hub (infra critique)"),
        ("stack_deploy", json!({ "stack": "web" }), "stack absente de deploy-allowlist"),
        ("stack_create", json!({ "name": "Mauvais Nom" }), "nom invalide (minuscules, chiffres, tirets)"),
        ("stack_create", json!({ "name": "web" }), "cette stack existe déjà"),
        ("stack_create", json!({ "name": "new", "image": "nginx", "domain": "pas un domaine" }), "domaine invalide"),
        ("stack_console", json!({ "stack": "web", "line": "x" }), "pas de console pour cette stack"),
        (
            "sso_set",
            json!({ "stack": "edge", "router": "x", "enabled": true }),
            "edge : verrou non modifiable depuis le hub (infra critique)",
        ),
        ("sso_set", json!({ "stack": "web", "router": "a.b", "enabled": true }), "routeur invalide"),
        ("mail_delete", json!({ "account_id": "A-B" }), "boîte invalide"),
        ("metrics_series", json!({ "range": "2h" }), "période invalide"),
        ("app_detail", json!({ "name": "web" }), "cette stack n'est pas une app GitHub"),
        ("app_build_log", json!({ "name": "web", "build_id": "../../x" }), "build invalide"),
        ("app_webhook", json!({ "name": "absente", "body": "{}", "signature": "sha256=0", "event": "push" }), "inconnu"),
        ("env_list_edit", json!({ "list": "x", "action": "add", "id": "1" }), "liste inconnue"),
    ] {
        assert_eq!(a.err(op, args.clone()).await, message, "{op} {args}");
    }
    let calls = a.m.text("calls");
    assert!(calls.lines().all(|l| l == "docker compose config --format json"), "aucune action attendue :\n{calls}");
}

/// Ni git, ni gh, ni Stalwart, ni deploy-allowlist, ni script DNS.
#[tokio::test]
async fn machine_minimale() {
    let a = Machine::new().start().await;
    assert_eq!(a.ok("capabilities", json!({})).await, json!({ "git": false, "gh": false, "stalwart": false }));
    let r = a
        .ok("stack_create", json!({ "name": "demo", "image": "nginx", "domain": "demo.example.com", "env": { "A": "1" } }))
        .await;
    assert_eq!(r, json!({ "ok": true, "name": "demo" }));
    assert_eq!(mode(&a.m.path("root/stacks/demo/.env")), 0o600);
    let list = a.ok("stacks", json!({})).await;
    let seen: Vec<_> =
        list["stacks"].as_array().unwrap().iter().map(|s| (&s["name"], &s["deployable"], &s["ssoLocked"])).collect();
    assert_eq!(seen, [(&json!("demo"), &json!(false), &json!(false)), (&json!("hub"), &json!(false), &json!(true))]);
    let d = a.ok("stack_detail", json!({ "stack": "demo" })).await;
    assert_eq!((&d["env"], &d["urls"]), (&json!([{ "key": "A", "length": 1 }]), &json!(["https://demo.example.com"])));
    a.ok("sso_set", json!({ "stack": "demo", "router": "demo", "enabled": true })).await;
    assert!(a.m.text("root/stacks/demo/compose.yaml").contains("traefik.http.routers.demo.middlewares=sso@docker\n"));

    // Édition : compose invalide refusé, démarrage raté annulé
    let before = a.m.text("root/stacks/demo/compose.yaml");
    assert_eq!(a.err("stack_save", json!({ "stack": "demo", "compose": "BROKEN" })).await, "invalid compose");
    let e = a.err("stack_save", json!({ "stack": "demo", "compose": "NOUP", "env": { "A": null, "B": "2" } })).await;
    assert_eq!(e, "échec du démarrage, ancienne version remise : cannot start");
    assert_eq!((a.m.text("root/stacks/demo/compose.yaml"), a.m.text("root/stacks/demo/.env")), (before, "A=1\n".to_string()));
    a.ok("stack_save", json!({ "stack": "demo", "env": { "A": null, "B": "2" } })).await;
    assert_eq!(a.ok("stack_env_reveal", json!({ "stack": "demo", "key": "B" })).await, json!({ "value": "2" }));

    let r = a.ok("stack_delete", json!({ "stack": "demo" })).await;
    let trash = PathBuf::from(r["trash"].as_str().unwrap());
    assert!(trash.starts_with(a.m.path("state/trash")) && trash.join("stack/compose.yaml").is_file());
    assert_eq!((mode(&trash), mode(&a.m.path("state/trash"))), (0o700, 0o700));
    assert_eq!((&r["dns"], &r["webhook"], &r["webhookOk"]), (&json!([]), &Value::Null, &Value::Null));
    assert_eq!(a.err("stack_detail", json!({ "stack": "demo" })).await, "stack inconnue");

    // GitHub et Stalwart absents : erreurs claires, une seule ligne de journal
    let gh = "apps depuis GitHub indisponibles : commande gh absente du serveur";
    assert_eq!(a.err("gh_repos", json!({})).await, gh);
    assert_eq!(a.err("app_create", json!({ "name": "web", "repo": "example/app", "branch": "main" })).await, gh);
    let mail = "Stalwart indisponible : pas de conteneur « stalwart » sur ce serveur";
    assert_eq!(a.err("mail_list", json!({})).await, mail);
    assert_eq!(a.err("mail_create", json!({ "address": "ann@example.com" })).await, mail);
    let log = a.m.text("log");
    assert_eq!(log.matches("Stalwart").count(), 1, "{log}");
    assert!(!log.contains("WARN") && !log.contains("ERROR"), "{log}");
}

#[tokio::test]
async fn historique_git_dns_et_deploiement() {
    let m = Machine::new().with_git().set("HUB_AGENT_PUBLIC_URL", "https://hub.example.com");
    let m = Machine {
        env: [m.env.clone(), vec![("HUB_AGENT_TRASH_DIR".into(), m.path("trash").display().to_string())]].concat(),
        ..m
    };
    std::fs::create_dir(m.path("root/scripts")).unwrap();
    let calls = m.path("calls").display().to_string();
    m.script("root/scripts/cf-dns.sh", &format!("echo \"dns $*\" >> {calls}"));
    m.script("root/scripts/deploy.sh", "echo \"deployed $1\"");
    m.write("root/deploy-allowlist", "demo\n");
    let a = m.start().await;
    assert_eq!(a.ok("capabilities", json!({})).await, json!({ "git": true, "gh": false, "stalwart": false }));
    a.ok("stack_create", json!({ "name": "demo", "image": "nginx", "domain": "demo.example.com" })).await;
    let git = format!("git -C {}", a.m.path("root").display());
    let author = "-c user.name=hub.example.com -c user.email=hub-agent@hub.example.com commit -q -m";
    let calls = a.m.text("calls");
    assert!(calls.contains("dns demo.example.com\n"), "{calls}");
    assert!(calls.contains(&format!("{git} add -A -- stacks/demo/compose.yaml\n")), "{calls}");
    let commit = format!("{git} {author} hub : nouvelle stack demo (demo.example.com) -- stacks/demo/compose.yaml\n");
    assert!(calls.contains(&commit), "{calls}");
    assert_eq!(a.ok("stack_deploy", json!({ "stack": "demo" })).await, json!({ "log": "deployed demo\n" }));
    a.ok("sso_set", json!({ "stack": "demo", "router": "demo", "enabled": true })).await;
    let r = a.ok("stack_delete", json!({ "stack": "demo" })).await;
    assert!(r["trash"].as_str().unwrap().starts_with(a.m.path("trash").to_str().unwrap()));
    let calls = a.m.text("calls");
    assert!(calls.contains(&format!("{git} {author} hub : verrou Discord activé sur demo/demo -- stacks/demo/compose.yaml\n")));
    assert!(calls.contains(&format!("{git} rm -q --cached -- stacks/demo/compose.yaml\n")), "{calls}");
}

#[tokio::test]
async fn listes_d_identifiants() {
    let m = Machine::new().set("HUB_AGENT_TOKEN", TOKEN);
    let m = Machine {
        env: [m.env.clone(), vec![("HUB_AGENT_ENV_LISTS".into(), m.path("lists.json").display().to_string())]].concat(),
        ..m
    };
    m.write(
        "lists.json",
        r#"[{"id": "site", "label": "Site admins", "url": "https://www.example.com", "stack": "website", "variable": "ADMIN_IDS"},
            {"id": "other", "label": "Other", "stack": "absente", "variable": "X"}]"#,
    );
    m.stack("website", "services: {}\n", "SECRET=s\nADMIN_IDS=222222222222222222\n");
    m.write("bin/docker", "#!/bin/sh\necho \"$PWD $* [$HUB_AGENT_TOKEN$HUB_AGENT_ROOT]\" >> \"${0%/*}/../calls\"\n");
    let a = m.start().await;
    let expected = json!({ "lists": [
        { "id": "site", "label": "Site admins", "url": "https://www.example.com", "ids": ["222222222222222222"] },
        { "id": "other", "label": "Other", "url": null, "ids": [] },
    ] });
    assert_eq!(a.ok("env_lists", json!({})).await, expected);
    let edit = |list: &str, action: &str, id: &str| json!({ "list": list, "action": action, "id": id });
    let r = a.ok("env_list_edit", edit("site", "add", "111111111111111111")).await;
    assert_eq!(r, json!({ "ids": ["111111111111111111", "222222222222222222"] }));
    assert_eq!(a.m.text("root/stacks/website/.env"), "SECRET=s\nADMIN_IDS=111111111111111111,222222222222222222\n");
    // Stack relancée, et rien de la configuration de l'agent dans l'environnement de docker
    let up = format!("{} compose up -d []\n", a.m.path("root/stacks/website").canonicalize().unwrap().display());
    assert!(a.m.text("calls").contains(&up), "{}", a.m.text("calls"));
    let r = a.ok("env_list_edit", edit("site", "remove", "222222222222222222")).await;
    assert_eq!(r, json!({ "ids": ["111111111111111111"] }));
    assert_eq!(a.err("env_list_edit", edit("site", "add", "12")).await, "identifiant invalide");
    assert_eq!(a.err("env_list_edit", edit("site", "set", "333333333333333333")).await, "action inconnue");
    assert_eq!(a.err("env_list_edit", edit("website", "add", "333333333333333333")).await, "liste inconnue");
    assert_eq!(a.err("env_list_edit", edit("other", "add", "333333333333333333")).await, "stack inconnue");
    let more = json!({ "list": "site", "action": "add", "id": "333333333333333333", "variable": "SECRET" });
    assert!(a.err("env_list_edit", more).await.contains("unexpected keyword argument 'variable'"));
    assert_eq!(a.m.text("root/stacks/website/.env"), "SECRET=s\nADMIN_IDS=111111111111111111\n");
}

fn sign(secret: &str, body: &str) -> String {
    let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body.as_bytes());
    format!("sha256={}", mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>())
}

async fn wait_build(a: &Agent, status: &str) -> Value {
    let t = Instant::now();
    loop {
        let d = a.ok("app_detail", json!({ "name": "web" })).await;
        if d["builds"][0]["endedAt"].is_string() {
            assert_eq!(d["builds"][0]["status"], status, "{d}");
            return d;
        }
        assert!(t.elapsed() < Duration::from_secs(30), "build pas terminé : {d}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn app_depuis_github() {
    let a = Machine::new().with_git().with_gh().set("HUB_AGENT_PUBLIC_URL", "https://hub.example.com/").start().await;
    assert_eq!(a.ok("capabilities", json!({})).await["gh"], true);
    let e = a.err("app_create", json!({ "name": "web", "repo": "other/app", "branch": "main" })).await;
    assert_eq!(e, "dépôt non autorisé (il faut en être admin sur GitHub)");
    let r = a.ok("app_create", json!({ "name": "web", "repo": "example/app", "branch": "main" })).await;
    assert_eq!(r, json!({ "ok": true, "name": "web", "webhook": "installé", "webhookOk": true }));
    let url = "https://hub.example.com/api/hooks/github/web";
    let hook: Value = serde_json::from_str(&a.m.text("hook.json")).unwrap();
    assert_eq!(hook["config"]["url"], url);
    // L'ancien webhook à la même adresse est remplacé, pas les autres
    assert!(a.m.text("calls").contains("-X DELETE repos/example/app/hooks/7\n") && !a.m.text("calls").contains("hooks/8"));

    let d = wait_build(&a, "déployé").await;
    assert_eq!((&d["webhookUrl"], &d["webhookSecret"], &d["current"]), (&json!(url), &json!(true), &json!("0123456789ab")));
    assert_eq!((&d["builds"][0]["message"], &d["builds"][0]["author"]), (&json!("Premier commit"), &json!("Ann")));
    assert!(a.m.text("root/stacks/web/compose.yaml").contains("image: hub-app/web:0123456789ab\n"));
    assert!(a.m.path("builds/web/Dockerfile").is_file());

    // Webhook signé
    let secret_path = a.m.path("state/apps/web/webhook.secret");
    assert_eq!(mode(&secret_path), 0o600);
    let secret = std::fs::read_to_string(secret_path).unwrap();
    let hook = |body: &str, signature: Value, event: &str| json!({ "name": "web", "body": body, "signature": signature, "event": event });
    let pong = a.ok("app_webhook", hook("{}", json!(sign(&secret, "{}")), "ping")).await;
    assert_eq!(pong, json!({ "ok": true, "message": "pong" }));
    assert_eq!(a.err("app_webhook", hook("{}", json!(sign(&secret, "{} ")), "ping")).await, "signature invalide");
    assert_eq!(a.err("app_webhook", hook("{}", Value::Null, "ping")).await, "signature invalide");
    let other = r#"{"ref": "refs/heads/dev"}"#;
    let r = a.ok("app_webhook", hook(other, json!(sign(&secret, other)), "push")).await;
    assert_eq!(r["message"], "autre branche : ignoré");

    // Build en échec : la version en service reste
    let app = a.m.text("root/stacks/web/app.json").replace("main", "absente");
    a.m.write("root/stacks/web/app.json", &app);
    let push = r#"{"ref": "refs/heads/absente", "after": "abc", "pusher": {"name": "ann"}}"#;
    let build = a.ok("app_webhook", hook(push, json!(sign(&secret, push)), "push")).await["build"].clone();
    let d = wait_build(&a, "échec").await;
    assert_eq!((&d["builds"][0]["reason"], &d["current"]), (&json!("push de ann"), &json!("0123456789ab")));
    let log = a.ok("app_build_log", json!({ "name": "web", "build_id": build })).await;
    let text = log["text"].as_str().unwrap();
    assert!(
        text.contains("Clonage de example/app (branche absente)") && text.contains("branch not found") && text.contains("ÉCHEC")
    );
    assert_eq!(log["offset"], text.len());
    assert_eq!(a.err("app_rollback", json!({ "name": "web", "build_id": build })).await, "version introuvable");
    let first = d["builds"][1]["id"].clone();
    assert_eq!(a.ok("app_rollback", json!({ "name": "web", "build_id": first })).await, json!({ "ok": true }));

    let r = a.ok("stack_delete", json!({ "stack": "web" })).await;
    assert_eq!((&r["webhook"], &r["webhookOk"]), (&json!("supprimé"), &json!(true)));
    assert!(Path::new(r["trash"].as_str().unwrap()).join("app-state/webhook.secret").is_file());
    assert!(!a.m.path("builds/web").exists() && !a.m.path("state/apps/web").exists());
}

/// Le Dockerfile et le contexte donnés à `docker build` sont dans le projet cloné, à la création comme aux déploiements
/// suivants ; sinon le build est refusé, et son historique dit pourquoi.
#[tokio::test]
async fn app_construite_dans_son_projet() {
    let m = Machine::new().with_git().with_gh();
    m.command(
        "docker",
        "case \"$*\" in build*) echo \"$BUILDX_GIT_INFO\" >> \"${0%/*}/../git-info\" ;; *\"compose ps\"*) echo running ;; esac",
    );
    m.write("outside", "FROM scratch\n");
    let outside = m.path("root/stacks").display().to_string();
    m.write("project", &format!("/bin/ln -s {outside} app"));
    let a = m.start().await;
    let builds = || a.m.text("calls").lines().filter(|l| l.starts_with("docker build ")).map(str::to_string).collect::<Vec<_>>();
    let refusal = |p: &str| format!("{p} n'est pas dans le projet cloné (lien vers l'extérieur ou sans cible)");

    // À la création
    a.ok("app_create", json!({ "name": "web", "repo": "example/app", "branch": "main", "context": "app" })).await;
    let d = wait_build(&a, "échec").await;
    assert_eq!((&d["builds"][0]["error"], &d["current"]), (&json!(refusal("app")), &json!("pending")));
    let log = a.ok("app_build_log", json!({ "name": "web", "build_id": d["builds"][0]["id"] })).await;
    assert!(log["text"].as_str().unwrap().contains(&format!("ÉCHEC : {}", refusal("app"))), "{log}");
    assert_eq!(builds(), Vec::<String>::new());

    // Projet ordinaire : Dockerfile dans un sous-dossier, hors du contexte, et un lien qui reste dans le projet
    let src = a.m.path("builds").canonicalize().unwrap().join("web").display().to_string();
    let config = |dockerfile: &str, context: &str| {
        let app = json!({ "repo": "example/app", "branch": "main", "dockerfile": dockerfile, "context": context });
        a.m.write("root/stacks/web/app.json", &app.to_string());
    };
    a.m.write("project", "/bin/mkdir app docker; /bin/cp Dockerfile docker/Dockerfile.prod; /bin/ln -s app current");
    config("docker/Dockerfile.prod", "current");
    a.ok("app_deploy", json!({ "name": "web" })).await;
    wait_build(&a, "déployé").await;
    let expected = format!("docker build --pull -t hub-app/web:0123456789ab -f {src}/docker/Dockerfile.prod {src}/app");
    assert_eq!(builds(), [expected]);
    // docker ne lance pas git dans le projet
    assert_eq!(a.m.text("git-info"), "false\n");

    // Aux déploiements suivants : la version en service reste
    let file = a.m.path("outside").display().to_string();
    for (project, dockerfile, context, refused) in [
        (format!("/bin/ln -s {outside} app"), "Dockerfile", "app", "app"),
        ("/bin/ln -s ../../root/stacks app".into(), "Dockerfile", "app", "app"),
        (format!("/bin/ln -s {outside} app"), "Dockerfile", "app/hub", "app/hub"),
        (format!("/bin/ln -sf {file} Dockerfile"), "Dockerfile", ".", "Dockerfile"),
        (format!("/bin/ln -s {} docker", a.m.path("").display()), "docker/outside", ".", "docker"),
        (format!("/bin/ln -s {file} .dockerignore"), "Dockerfile", ".", ".dockerignore"),
        (format!("/bin/ln -s {file} Dockerfile.dockerignore"), "Dockerfile", ".", "Dockerfile.dockerignore"),
    ] {
        a.m.write("project", &project);
        config(dockerfile, context);
        a.ok("app_deploy", json!({ "name": "web" })).await;
        let d = wait_build(&a, "échec").await;
        assert_eq!((&d["builds"][0]["error"], &d["current"]), (&json!(refusal(refused)), &json!("0123456789ab")), "{project}");
        assert_eq!(builds().len(), 1, "{project}");
    }
}

/// Sans adresse publique, l'app se crée quand même : seul le webhook manque, et la réponse dit pourquoi.
#[tokio::test]
async fn app_sans_adresse_publique() {
    let a = Machine::new().with_gh().start().await;
    let r = a.ok("app_create", json!({ "name": "web", "repo": "example/app", "branch": "absente" })).await;
    assert_eq!(r["webhook"], "échec (adresse publique du hub non configurée (HUB_AGENT_PUBLIC_URL de l'agent))");
    assert_eq!(wait_build(&a, "échec").await["webhookUrl"], "");
    assert!(!a.m.text("calls").contains("DELETE"));
}

#[test]
fn configuration_refusee_au_demarrage() {
    let m = Machine::new().set("HUB_AGENT_PUBLIC_URL", "hub.example.com");
    let out = {
        let _guard = write_or_spawn();
        m.process().output().unwrap()
    };
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(text.contains("HUB_AGENT_PUBLIC_URL: 'hub.example.com' is not a web address"), "{text}");
}
