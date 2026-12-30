-- Groupes `app:<slug>` d'apps supprimées : retirés (ils donneraient l'accès à une future app au même slug).
DELETE FROM groups WHERE name LIKE 'app:%' AND substr(name, 5) NOT IN (SELECT slug FROM apps);
