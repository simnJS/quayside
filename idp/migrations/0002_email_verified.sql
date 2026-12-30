-- E-mail Discord : vérifié ou non (champ `verified` de Discord), mis à jour à chaque connexion.
-- Les e-mails importés d'Authentik partent non vérifiés jusqu'à la prochaine connexion Discord.
ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0;
