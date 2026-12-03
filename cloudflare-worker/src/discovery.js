// GitHub serves the legacy catalog. Managed projects use current D1 visibility on every read.
const managed = (id) => typeof id === "string" && id.startsWith("sc_");

export async function visiblePacks(
  env,
  gameId,
  legacyPacks,
  targetLanguage = "",
) {
  const result = await env.PROJECTS.prepare(
    "SELECT p.id,p.title,p.game_id,p.login,p.selected,v.digest,v.number FROM projects p JOIN versions v ON v.project=p.id AND v.number=p.selected WHERE p.game_id=? AND p.visibility='public' ORDER BY p.created DESC",
  )
    .bind(gameId)
    .all();
  const legacy = new Map(legacyPacks.map((pack) => [pack.pack_id, pack]));
  const listed = result.results.map((row) => {
    const cached = legacy.get(row.id);
    if (cached?.latest_version?.version_number === row.number)
      return { ...cached, title: row.title };
    return {
      pack_id: row.id,
      game_id: row.game_id,
      title: row.title,
      author: { display_name: row.login },
      latest_version: { version_number: row.number, pack_sha256: row.digest },
      pending_mirror: true,
    };
  });
  return [
    ...listed,
    ...legacyPacks.filter((pack) => !managed(pack.pack_id)),
  ].filter((pack) => !targetLanguage || pack.target_lang === targetLanguage);
}

export async function visibleGames(env, legacy, fetchGameIndex) {
  const current = await env.PROJECTS.prepare(
    "SELECT game_id,count(*) AS n FROM projects WHERE visibility='public' GROUP BY game_id",
  ).all();
  const managedGames = await env.PROJECTS.prepare(
    "SELECT DISTINCT game_id FROM mirror_games",
  ).all();
  const affected = new Set(managedGames.results.map((row) => row.game_id));
  const counts = new Map(current.results.map((row) => [row.game_id, row.n]));
  const games = [];
  for (const game of legacy.games || []) {
    let count = game.packs_count;
    if (affected.has(game.game_id)) {
      const data = await fetchGameIndex(game.game_id);
      // Legacy titles can be copied from a withdrawn managed project. Choose an authorized title.
      const allowed = data.filter((pack) => !managed(pack.pack_id));
      count = allowed.length + (counts.get(game.game_id) || 0);
      if (count)
        games.push({
          ...game,
          game_name: allowed[0]?.game_name || game.game_id,
          packs_count: count,
        });
    } else games.push(game);
    counts.delete(game.game_id);
  }
  for (const [game_id, n] of counts)
    games.push({ game_id, game_name: game_id, packs_count: n });
  return { games };
}
