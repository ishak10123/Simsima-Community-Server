CREATE TABLE mirror_games (game_id TEXT PRIMARY KEY);
-- statement
INSERT OR IGNORE INTO mirror_games SELECT DISTINCT game_id FROM projects WHERE visibility='public';
-- statement
CREATE TRIGGER record_public_game AFTER UPDATE OF visibility ON projects WHEN NEW.visibility='public' BEGIN
  INSERT OR IGNORE INTO mirror_games(game_id) VALUES(NEW.game_id);
END;
