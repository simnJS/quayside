//! Schéma SQLite. Tables du cœur ici ; chaque sous-système crée les siennes dans sa fonction `schema`
//! (idempotente, `CREATE TABLE IF NOT EXISTS`), appelée à chaque ouverture.

use anyhow::Result;
use rusqlite::Connection;

const CORE: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Domaines servis (noms ASCII en minuscules)
CREATE TABLE IF NOT EXISTS domains (
    name TEXT PRIMARY KEY,
    created INTEGER NOT NULL
);

-- Boîtes : `user` = boîte d'une personne (on s'y connecte), `group` = boîte d'équipe (ouverte par ses membres)
CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    address TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK (kind IN ('user', 'group')),
    name TEXT NOT NULL DEFAULT '',
    quota INTEGER NOT NULL DEFAULT 0,
    used INTEGER NOT NULL DEFAULT 0,
    modseq INTEGER NOT NULL DEFAULT 0,
    created INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS aliases (
    address TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS aliases_account ON aliases(account_id);

-- Membres d'une boîte d'équipe : la voient et envoient depuis son adresse
CREATE TABLE IF NOT EXISTS members (
    group_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    member_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, member_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS members_member ON members(member_id);

-- Boîte d'une personne partagée avec une autre : voit et gère, n'envoie pas depuis l'adresse
CREATE TABLE IF NOT EXISTS shares (
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    grantee_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    PRIMARY KEY (account_id, grantee_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS shares_grantee ON shares(grantee_id);

-- État JMAP (modseq du compte au dernier changement du type)
CREATE TABLE IF NOT EXISTS states (
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    modseq INTEGER NOT NULL,
    PRIMARY KEY (account_id, type)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS mailboxes (
    id INTEGER PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    parent_id INTEGER REFERENCES mailboxes(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    role TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS mailboxes_account ON mailboxes(account_id);
CREATE UNIQUE INDEX IF NOT EXISTS mailboxes_role ON mailboxes(account_id, role) WHERE role IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS mailboxes_name ON mailboxes(account_id, ifnull(parent_id, 0), name);

-- Contenus (fichier blobs/<2 premiers>/<sha256>) ; `refs` = messages qui l'utilisent
CREATE TABLE IF NOT EXISTS blobs (
    hash TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    refs INTEGER NOT NULL DEFAULT 0,
    created INTEGER NOT NULL
) WITHOUT ROWID;

-- Fichiers envoyés par le webmail (pièces jointes), utilisables par ce compte ; oubliés après 24 h
CREATE TABLE IF NOT EXISTS uploads (
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    hash TEXT NOT NULL,
    type TEXT NOT NULL,
    size INTEGER NOT NULL,
    created INTEGER NOT NULL,
    PRIMARY KEY (account_id, hash)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS threads (
    id INTEGER PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE
);

-- Message-ID (sans chevrons) vus dans un compte → fil
CREATE TABLE IF NOT EXISTS thread_refs (
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    msgid TEXT NOT NULL,
    thread_id INTEGER NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
    PRIMARY KEY (account_id, msgid)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS thread_refs_thread ON thread_refs(thread_id);

-- Métadonnées d'un message (le brut est dans `blobs`) ; adresses et listes d'identifiants en JSON
CREATE TABLE IF NOT EXISTS emails (
    id INTEGER PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    thread_id INTEGER NOT NULL REFERENCES threads(id),
    blob TEXT NOT NULL,
    size INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    sent_at TEXT,
    message_id TEXT,
    in_reply_to TEXT,
    refs TEXT,
    subject TEXT,
    base_subject TEXT NOT NULL DEFAULT '',
    from_ TEXT,
    sender TEXT,
    to_ TEXT,
    cc TEXT,
    bcc TEXT,
    reply_to TEXT,
    preview TEXT NOT NULL DEFAULT '',
    has_attachment INTEGER NOT NULL DEFAULT 0
);
-- Liste du webmail : parcours dans l'ordre (récent d'abord, départagé par l'id) sans tri
DROP INDEX IF EXISTS emails_account_received;
CREATE INDEX IF NOT EXISTS emails_account_order ON emails(account_id, received_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS emails_thread ON emails(thread_id);
CREATE INDEX IF NOT EXISTS emails_blob ON emails(blob);

CREATE TABLE IF NOT EXISTS email_mailboxes (
    email_id INTEGER NOT NULL REFERENCES emails(id) ON DELETE CASCADE,
    mailbox_id INTEGER NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    PRIMARY KEY (email_id, mailbox_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS email_mailboxes_mailbox ON email_mailboxes(mailbox_id, email_id);

CREATE TABLE IF NOT EXISTS email_keywords (
    email_id INTEGER NOT NULL REFERENCES emails(id) ON DELETE CASCADE,
    keyword TEXT NOT NULL,
    PRIMARY KEY (email_id, keyword)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS email_keywords_keyword ON email_keywords(keyword, email_id);

-- Recherche plein texte (sans copie du texte : contentless), rowid = id du message
CREATE VIRTUAL TABLE IF NOT EXISTS email_fts USING fts5(
    subject, addresses, body,
    content = '', contentless_delete = 1,
    tokenize = 'unicode61 remove_diacritics 2'
);

CREATE TABLE IF NOT EXISTS identities (
    id INTEGER PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL,
    reply_to TEXT,
    bcc TEXT,
    text_signature TEXT NOT NULL DEFAULT '',
    html_signature TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS identities_account ON identities(account_id);

-- Envois du webmail (EmailSubmission)
CREATE TABLE IF NOT EXISTS submissions (
    id INTEGER PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    email_id INTEGER NOT NULL,
    thread_id INTEGER NOT NULL,
    identity_id INTEGER NOT NULL,
    envelope TEXT NOT NULL,
    send_at INTEGER NOT NULL,
    undo_status TEXT NOT NULL DEFAULT 'final'
);
CREATE INDEX IF NOT EXISTS submissions_account ON submissions(account_id);
"#;

pub const VERSION: i64 = 1;

pub fn init(c: &mut Connection) -> Result<()> {
    c.execute_batch(CORE)?;
    c.execute("INSERT INTO meta (key, value) VALUES ('schema', ?1) ON CONFLICT (key) DO NOTHING", [VERSION.to_string()])?;
    crate::queue::schema(c)?;
    crate::smtp::schema(c)?;
    crate::spam::schema(c)?;
    crate::reports::schema(c)?;
    crate::dkim::schema(c)?;
    crate::import::schema(c)?;
    Ok(())
}
