//! Traitement d'une requête JMAP : capacités, références arrière (`#…`, RFC 8620 §3.7), identifiants de création,
//! aiguillage vers les méthodes, erreurs de méthode et réponses `*/set` communes.

use super::budget::{Budget, MAX_WEIGHT, weight};
use super::{CORE, MAIL, MAX_CALLS, MAX_OBJECTS, QUOTA, SUBMISSION, email, mailbox, submission};
use crate::SharedCtx;
use crate::i18n::t;
use crate::memory::{Claim, Refusal};
use crate::store::account::{Access, Account, Login};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Erreur d'une méthode (`["error", {type, description}, id]`)
#[derive(Debug)]
pub struct MethodError {
    pub kind: &'static str,
    pub description: Option<String>,
}

impl MethodError {
    pub fn new(kind: &'static str) -> Self {
        Self { kind, description: None }
    }

    pub fn with(kind: &'static str, description: impl Into<String>) -> Self {
        Self { kind, description: Some(description.into()) }
    }

    pub fn invalid(description: impl Into<String>) -> Self {
        Self::with("invalidArguments", description)
    }

    fn to_json(&self) -> Value {
        let mut v = json!({ "type": self.kind });
        if let Some(d) = &self.description {
            v["description"] = json!(d);
        }
        v
    }
}

/// Pas de place en ce moment (RFC 8620 §3.6.2)
pub const UNAVAILABLE: &str = "serverUnavailable";

/// Place refusée : l'erreur qui lui correspond ; sinon panne interne, journalisée et renvoyée sans détail au client
pub fn server(e: anyhow::Error) -> MethodError {
    if let Some(r) = e.downcast_ref::<Refusal>() {
        return (*r).into();
    }
    tracing::error!("JMAP: {e:#}");
    MethodError::with("serverFail", t!("erreur interne du serveur mail", "internal error of the mail server"))
}

/// Réponses d'une méthode : la principale, puis les éventuelles réponses implicites (ex. `Email/set` après
/// `EmailSubmission/set`)
pub type MethodResult = Result<Vec<(&'static str, Value)>, MethodError>;

/// Refus d'un objet dans un `*/set` (SetError)
#[derive(Debug, Clone)]
pub struct SetError {
    pub kind: &'static str,
    pub description: String,
    pub properties: Vec<String>,
}

impl SetError {
    pub fn new(kind: &'static str, description: impl Into<String>) -> Self {
        Self { kind, description: description.into(), properties: vec![] }
    }

    pub fn props(description: impl Into<String>, props: &[&str]) -> Self {
        Self {
            kind: "invalidProperties",
            description: description.into(),
            properties: props.iter().map(|p| p.to_string()).collect(),
        }
    }

    pub fn to_json(&self) -> Value {
        let mut v = json!({ "type": self.kind, "description": self.description });
        if !self.properties.is_empty() {
            v["properties"] = json!(self.properties);
        }
        v
    }
}

/// Résultat d'un `*/set`
#[derive(Default)]
pub struct SetResponse {
    pub created: Map<String, Value>,
    pub updated: Map<String, Value>,
    pub destroyed: Vec<String>,
    pub not_created: Map<String, Value>,
    pub not_updated: Map<String, Value>,
    pub not_destroyed: Map<String, Value>,
}

impl SetResponse {
    pub fn into_json(self, account_id: &str, old_state: &str, new_state: &str) -> Value {
        let opt = |m: Map<String, Value>| if m.is_empty() { Value::Null } else { Value::Object(m) };
        json!({
            "accountId": account_id,
            "oldState": old_state,
            "newState": new_state,
            "created": opt(self.created),
            "updated": opt(self.updated),
            "destroyed": if self.destroyed.is_empty() { Value::Null } else { json!(self.destroyed) },
            "notCreated": opt(self.not_created),
            "notUpdated": opt(self.not_updated),
            "notDestroyed": opt(self.not_destroyed),
        })
    }
}

/// Réponse d'un `*/get` (la liste est déplacée, jamais recopiée)
pub fn get_response(account_id: String, state: String, list: Vec<Value>, not_found: Vec<String>) -> Value {
    Value::Object(Map::from_iter([
        ("accountId".to_string(), Value::String(account_id)),
        ("state".to_string(), Value::String(state)),
        ("list".to_string(), Value::Array(list)),
        ("notFound".to_string(), not_found.into()),
    ]))
}

/// Contexte d'une requête : utilisateur, identifiants créés (référençables par `#id` dans les appels suivants), budget,
/// et si une écriture a déjà été faite
pub struct Cx<'a> {
    pub ctx: &'a SharedCtx,
    pub login: &'a Login,
    pub created: HashMap<String, String>,
    pub budget: Budget,
    pub applied: bool,
}

impl Cx<'_> {
    /// Objet d'un `*/set` qui n'a pas pu être traité. Faute de place alors que rien n'est encore écrit, toute la requête
    /// est abandonnée (elle sera reprise) ; ensuite, seul cet objet est refusé.
    pub fn refused(&self, e: anyhow::Error) -> Result<SetError, MethodError> {
        match e.downcast_ref::<Refusal>() {
            Some(Refusal::Busy) if self.applied => Ok(SetError::new("rateLimit", Refusal::Busy.to_string())),
            Some(Refusal::TooLarge) => Ok(SetError::new("tooLarge", Refusal::TooLarge.to_string())),
            _ => Err(server(e)),
        }
    }

    /// Compte visé par `accountId` et l'accès de l'utilisateur
    pub fn account(&self, args: &Value) -> Result<(Account, Access), MethodError> {
        let id = args
            .get("accountId")
            .and_then(Value::as_str)
            .ok_or_else(|| MethodError::invalid(t!("accountId manquant", "missing accountId")))?;
        self.login.access(id).map(|(a, x)| (a.clone(), x)).ok_or_else(|| MethodError::new("accountNotFound"))
    }
}

/// `#creationId` → identifiant créé plus tôt dans la requête ; tout le reste inchangé
pub fn resolve_ref(created: &HashMap<String, String>, s: &str) -> String {
    match s.strip_prefix('#') {
        Some(r) => created.get(r).cloned().unwrap_or_else(|| s.to_string()),
        None => s.to_string(),
    }
}

/// Tableau de chaînes, chacune gardée une fois, dans l'ordre
fn distinct(a: &[Value], bad: impl Fn() -> MethodError) -> Result<Vec<String>, MethodError> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for v in a {
        let s = v.as_str().ok_or_else(&bad)?;
        if seen.insert(s) {
            out.push(s.to_string());
        }
    }
    Ok(out)
}

/// `ids` d'un `*/get`, sans doublons (RFC 8620 §5.1) : `None` = tous
pub fn ids_arg(args: &Value) -> Result<Option<Vec<String>>, MethodError> {
    match args.get("ids") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(a)) => {
            if a.len() > MAX_OBJECTS {
                return Err(MethodError::new("requestTooLarge"));
            }
            distinct(a, || MethodError::invalid(t!("ids : chaînes attendues", "ids: strings expected"))).map(Some)
        }
        _ => Err(MethodError::invalid(t!("ids : tableau attendu", "ids: array expected"))),
    }
}

/// `properties` d'un `*/get`, sans doublons : `None` = propriétés par défaut
pub fn props_arg(args: &Value, key: &str) -> Result<Option<Vec<String>>, MethodError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(a)) => {
            distinct(a, || MethodError::invalid(t!("{key} : chaînes attendues", "{key}: strings expected"))).map(Some)
        }
        _ => Err(MethodError::invalid(t!("{key} : tableau attendu", "{key}: array expected"))),
    }
}

/// `ifInState` d'un `*/set`
pub fn check_state(args: &Value, current: &str) -> Result<(), MethodError> {
    match args.get("ifInState").and_then(Value::as_str) {
        Some(s) if s != current => Err(MethodError::new("stateMismatch")),
        _ => Ok(()),
    }
}

/// Pointeur JSON de RFC 8620 §3.7 (`*` = chaque élément d'un tableau, résultats aplatis) ; tout ce qui est parcouru ou
/// copié est d'abord compté dans le budget
pub fn pointer(v: &Value, path: &str, budget: &mut Budget) -> Result<Option<Value>, Refusal> {
    if path.is_empty() {
        return eval(v, &[], budget);
    }
    let Some(path) = path.strip_prefix('/') else { return Ok(None) };
    budget.nodes(path.split('/').count())?;
    let tokens: Vec<String> = path.split('/').map(|t| t.replace("~1", "/").replace("~0", "~")).collect();
    eval(v, &tokens, budget)
}

fn eval(v: &Value, tokens: &[String], budget: &mut Budget) -> Result<Option<Value>, Refusal> {
    let Some((first, rest)) = tokens.split_first() else {
        budget.charge(v)?;
        return Ok(Some(v.clone()));
    };
    let next = match v {
        Value::Array(a) if first == "*" => {
            budget.nodes(a.len())?;
            let mut out = Vec::new();
            for item in a {
                match eval(item, rest, budget)? {
                    Some(Value::Array(inner)) => out.extend(inner),
                    Some(x) => out.push(x),
                    None => return Ok(None),
                }
            }
            return Ok(Some(Value::Array(out)));
        }
        Value::Array(a) => first.parse::<usize>().ok().and_then(|i| a.get(i)),
        Value::Object(o) => o.get(first.as_str()),
        _ => None,
    };
    next.map_or(Ok(None), |n| eval(n, rest, budget))
}

/// Remplace les arguments `#nom` (ResultReference) par la valeur tirée d'une réponse précédente, dans la limite du budget
fn resolve_refs(args: Map<String, Value>, responses: &[Value], budget: &mut Budget) -> Result<Map<String, Value>, MethodError> {
    let (refs, mut out): (Map<String, Value>, Map<String, Value>) = args.into_iter().partition(|(k, _)| k.starts_with('#'));
    for (k, v) in &refs {
        let name = &k[1..];
        if out.contains_key(name) {
            return Err(MethodError::invalid(t!("{name} et #{name} à la fois", "both {name} and #{name}")));
        }
        let bad = || MethodError::with("invalidResultReference", t!("référence #{name} invalide", "invalid reference #{name}"));
        let (Some(result_of), Some(ref_name), Some(path)) = (
            v.get("resultOf").and_then(Value::as_str),
            v.get("name").and_then(Value::as_str),
            v.get("path").and_then(Value::as_str),
        ) else {
            return Err(bad());
        };
        let resp = responses
            .iter()
            .find(|r| r.get(2).and_then(Value::as_str) == Some(result_of) && r.get(0).and_then(Value::as_str) == Some(ref_name))
            .ok_or_else(bad)?;
        let value = pointer(&resp[1], path, budget)?.ok_or_else(bad)?;
        out.insert(name.to_string(), value);
    }
    Ok(out)
}

/// `[nom, arguments, id]`
fn invocation(call: Value) -> Option<(String, Map<String, Value>, String)> {
    let Value::Array(parts) = call else { return None };
    let mut parts = parts.into_iter();
    match (parts.next()?, parts.next()?, parts.next()?) {
        (Value::String(name), Value::Object(args), Value::String(id)) => Some((name, args, id)),
        _ => None,
    }
}

const KNOWN: [&str; 5] = [CORE, MAIL, SUBMISSION, QUOTA, "urn:ietf:params:jmap:vacationresponse"];

async fn dispatch(cx: &mut Cx<'_>, name: &str, args: Value) -> MethodResult {
    match name {
        "Core/echo" => Ok(vec![("Core/echo", args)]),
        "Mailbox/get" => mailbox::get(cx, args).await,
        "Mailbox/set" => mailbox::set(cx, args).await,
        "Email/get" => email::get(cx, args).await,
        "Email/query" => email::query(cx, args).await,
        "Email/set" => email::set(cx, args).await,
        "Thread/get" => email::thread_get(cx, args).await,
        "Identity/get" => submission::identity_get(cx, args).await,
        "Identity/set" => submission::identity_set(cx, args).await,
        "EmailSubmission/get" => submission::get(cx, args).await,
        "EmailSubmission/set" => submission::set(cx, args).await,
        "Quota/get" => submission::quota_get(cx, args).await,
        n if n.ends_with("/changes") || n.ends_with("/queryChanges") => Err(MethodError::new("cannotCalculateChanges")),
        _ => Err(MethodError::new("unknownMethod")),
    }
}

/// Un appel, références résolues ; un `*/set` n'est appliqué que si sa réponse a sa place
async fn call_method(cx: &mut Cx<'_>, name: &str, args: Map<String, Value>, responses: &[Value]) -> MethodResult {
    let args = resolve_refs(args, responses, &mut cx.budget)?;
    let _room = if name.ends_with("/set") { Some(cx.budget.working(set_room(&args))?) } else { None };
    dispatch(cx, name, Value::Object(args)).await
}

/// Requête refusée en entier
#[derive(Debug)]
pub enum Reject {
    /// Erreur au niveau de la requête : (type, détail)
    Problem(&'static str, String),
    /// Pas de place en ce moment ; rien n'a été écrit, elle peut être reprise telle quelle
    Busy,
}

/// Place d'un `*/set`, prise avant de l'appliquer : ses arguments recopiés et sa réponse
fn set_room(args: &Map<String, Value>) -> usize {
    let count = |k: &str| match args.get(k) {
        Some(Value::Object(o)) => o.len().min(MAX_OBJECTS),
        Some(Value::Array(a)) => a.len().min(MAX_OBJECTS),
        _ => 0,
    };
    let others: usize = ["update", "destroy", "onSuccessUpdateEmail", "onSuccessDestroyEmail"].into_iter().map(count).sum();
    let args: usize = args.values().map(weight).sum();
    4096 + 2 * args + 2048 * count("create") + 1024 * others
}

/// Requête complète, dans la mémoire de `claim`
pub async fn process(ctx: &SharedCtx, login: &Login, req: Value, claim: &Arc<Claim>) -> Result<Value, Reject> {
    process_within(ctx, login, req, Budget::within(MAX_WEIGHT, claim)).await
}

/// `process` dans un budget donné. Un appel qui le dépasserait répond `requestTooLarge` ; la réponse d'un `*/set`, déjà
/// appliqué, est toujours donnée, et un budget vide refuse les appels suivants sans les exécuter. Faute de place dans
/// la mémoire commune : `Reject::Busy` tant que rien n'est écrit, ensuite l'appel seul répond `serverUnavailable`.
pub async fn process_within(ctx: &SharedCtx, login: &Login, req: Value, budget: Budget) -> Result<Value, Reject> {
    let not_request = |d: String| Reject::Problem("notRequest", d);
    let Value::Object(mut obj) = req else {
        return Err(not_request(t!("objet Request attendu", "Request object expected")));
    };
    let using = obj.get("using").and_then(Value::as_array).ok_or_else(|| not_request(t!("using manquant", "missing using")))?;
    for u in using {
        let u = u.as_str().ok_or_else(|| not_request(t!("using : chaînes attendues", "using: strings expected")))?;
        if !KNOWN.contains(&u) {
            return Err(Reject::Problem("unknownCapability", t!("capacité inconnue : {u}", "unknown capability: {u}")));
        }
    }
    let Some(Value::Array(calls)) = obj.remove("methodCalls") else {
        return Err(not_request(t!("methodCalls manquant", "missing methodCalls")));
    };
    if calls.len() > MAX_CALLS {
        return Err(Reject::Problem(
            "limit",
            t!("maxCallsInRequest : {MAX_CALLS} appels au plus", "maxCallsInRequest: at most {MAX_CALLS} calls"),
        ));
    }
    let mut created = HashMap::new();
    if let Some(m) = obj.get("createdIds").and_then(Value::as_object) {
        for (k, v) in m {
            if let Some(v) = v.as_str() {
                created.insert(k.clone(), v.to_string());
            }
        }
    }
    let mut cx = Cx { ctx, login, created, budget, applied: false };
    let mut responses: Vec<Value> = Vec::with_capacity(calls.len());
    for call in calls {
        let Some((name, args, id)) = invocation(call) else {
            return Err(not_request(t!(
                "appel mal formé : [nom, arguments, id] attendu",
                "malformed call: [name, arguments, id] expected"
            )));
        };
        let set = name.ends_with("/set");
        let out = if cx.budget.is_empty() {
            Err(Refusal::TooLarge.into())
        } else {
            call_method(&mut cx, &name, args, &responses).await
        };
        let out = match out {
            Err(e) if e.kind == UNAVAILABLE && !cx.applied => return Err(Reject::Busy),
            out => out,
        };
        cx.applied |= set && out.is_ok();
        // Déjà appliqué, ou petite erreur : toujours donné
        let keep = out.is_err() || set;
        for (n, v) in out.unwrap_or_else(|e| vec![("error", e.to_json())]) {
            let (n, v) = if keep {
                cx.budget.charge_always(&v);
                (n, v)
            } else {
                match cx.budget.charge(&v) {
                    Ok(()) => (n, v),
                    Err(Refusal::Busy) if !cx.applied => return Err(Reject::Busy),
                    Err(e) => ("error", MethodError::from(e).to_json()),
                }
            };
            responses.push(Value::Array(vec![n.into(), v, id.as_str().into()]));
        }
    }
    let mut out = json!({ "sessionState": super::session_state(login) });
    out["methodResponses"] = Value::Array(responses);
    if obj.contains_key("createdIds") {
        out["createdIds"] = json!(cx.created);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointeurs_et_references() {
        let v = json!({ "ids": ["a", "b"], "list": [{ "threadId": "t1", "emailIds": ["x", "y"] }, { "threadId": "t2", "emailIds": ["z"] }] });
        let at = |v: &Value, path: &str| pointer(v, path, &mut Budget::new(MAX_WEIGHT)).unwrap();
        assert_eq!(at(&v, "/ids"), Some(json!(["a", "b"])));
        assert_eq!(at(&v, "/list/*/threadId"), Some(json!(["t1", "t2"])));
        assert_eq!(at(&v, "/list/*/emailIds"), Some(json!(["x", "y", "z"])));
        assert_eq!(at(&v, "/list/1/threadId"), Some(json!("t2")));
        assert_eq!(at(&v, "/absent"), None);
        assert_eq!(at(&v, "sans-barre"), None);
        let responses = vec![json!(["Email/query", { "ids": ["e1"] }, "q"])];
        let args = json!({ "accountId": "a", "#ids": { "resultOf": "q", "name": "Email/query", "path": "/ids" } });
        let r = resolve_refs(args.as_object().unwrap().clone(), &responses, &mut Budget::new(MAX_WEIGHT)).unwrap();
        assert_eq!(r["ids"], json!(["e1"]));
        let bad = json!({ "#ids": { "resultOf": "q", "name": "Email/get", "path": "/ids" } });
        assert_eq!(
            resolve_refs(bad.as_object().unwrap().clone(), &responses, &mut Budget::new(MAX_WEIGHT)).unwrap_err().kind,
            "invalidResultReference"
        );
        let mut created = HashMap::new();
        created.insert("d".to_string(), "e12".to_string());
        assert_eq!(resolve_ref(&created, "#d"), "e12");
        assert_eq!(resolve_ref(&created, "e5"), "e5");
    }

    /// Une valeur tirée d'une réponse est comptée en entier, chaque fois qu'elle est reprise
    #[test]
    fn references_dans_le_budget() {
        let responses = vec![json!(["Core/echo", { "x": "a".repeat(1000), "vides": vec![json!([]); 1000] }, "e"])];
        let refs = |n: usize, path: &str| {
            let one = json!({ "resultOf": "e", "name": "Core/echo", "path": path });
            (0..n).map(|i| (format!("#{i}"), one.clone())).collect::<Map<_, _>>()
        };
        let run = |n, path: &str, weight| resolve_refs(refs(n, path), &responses, &mut Budget::new(weight));
        assert_eq!(run(3, "/x", 4000).unwrap().len(), 3);
        assert_eq!(run(4, "/x", 4000).unwrap_err().kind, "requestTooLarge");
        assert_eq!(run(1, "", 4000).unwrap_err().kind, "requestTooLarge");
        // Un parcours compte même quand son résultat est vide
        assert_eq!(run(1, "/vides/*", 100_000).unwrap()["0"], json!([]));
        assert_eq!(run(3, "/vides/*", 100_000).unwrap_err().kind, "requestTooLarge");
        assert_eq!(run(1, &"/x".repeat(1000), 4000).unwrap_err().kind, "requestTooLarge");
    }

    #[test]
    fn listes_sans_doublons() {
        let args = json!({ "ids": ["b", "a", "b"], "properties": ["id", "id", "size"] });
        assert_eq!(ids_arg(&args).unwrap().unwrap(), ["b", "a"]);
        assert_eq!(props_arg(&args, "properties").unwrap().unwrap(), ["id", "size"]);
    }
}
