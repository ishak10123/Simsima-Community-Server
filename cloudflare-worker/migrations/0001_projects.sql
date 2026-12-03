CREATE TABLE projects (
  id TEXT PRIMARY KEY, owner INTEGER NOT NULL, login TEXT NOT NULL,
  title TEXT NOT NULL, game_id TEXT NOT NULL, created TEXT NOT NULL,
  visibility TEXT NOT NULL DEFAULT 'private' CHECK(visibility IN ('private','unlisted','public')),
  selected INTEGER, link_hash TEXT UNIQUE, link_expiry INTEGER
);
-- statement
CREATE INDEX projects_owner ON projects(owner,created);
-- statement
CREATE TABLE versions (
  project TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE, number INTEGER NOT NULL,
  object_key TEXT NOT NULL UNIQUE, digest TEXT NOT NULL, bytes INTEGER NOT NULL,
  request_id TEXT NOT NULL, created TEXT NOT NULL,
  PRIMARY KEY(project,number), UNIQUE(project,request_id)
);
-- statement
CREATE TABLE web_sessions (hash TEXT PRIMARY KEY, flow TEXT UNIQUE NOT NULL, owner INTEGER NOT NULL, login TEXT NOT NULL, expiry INTEGER NOT NULL);
-- statement
CREATE TABLE public_history (id TEXT PRIMARY KEY);
-- statement
CREATE TABLE file_gc (object_key TEXT PRIMARY KEY, due INTEGER NOT NULL);
-- statement
CREATE INDEX gc_due ON file_gc(due);
-- statement
CREATE TRIGGER release_deleted AFTER DELETE ON versions BEGIN
  INSERT OR REPLACE INTO file_gc(object_key,due) VALUES(OLD.object_key,unixepoch());
END;
-- statement
CREATE TRIGGER project_quota BEFORE INSERT ON projects WHEN
  (SELECT count(*) FROM projects WHERE owner=NEW.owner)>=50
BEGIN SELECT RAISE(ABORT,'project quota'); END;
-- statement
CREATE TRIGGER version_quota BEFORE INSERT ON versions WHEN
  (SELECT coalesce(sum(v.bytes),0) FROM versions v JOIN projects p ON p.id=v.project
    WHERE p.owner=(SELECT owner FROM projects WHERE id=NEW.project))+NEW.bytes>104857600
  OR (SELECT count(*) FROM versions WHERE project=NEW.project)>=100
BEGIN SELECT RAISE(ABORT,'version quota'); END;
-- statement
CREATE TABLE reports (id INTEGER PRIMARY KEY, pack TEXT NOT NULL, reason TEXT NOT NULL, detail TEXT NOT NULL, created TEXT NOT NULL);
