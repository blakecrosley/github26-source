// Reads every commit of a year from many repositories, several requests at a time. Most repositories
// fit in one page, so first pages are asked for a handful of repositories in one question. GitHub hands
// out a hundred commits a page and each page names the next, so one big repository would be read in
// single file long after the rest are done. When the first page shows a repository is big, its year
// is cut into date ranges that are read side by side.

const SPLIT = 600;               // a range with more commits than this is cut up
const PIECE = 400;               // into pieces of about this many, four or five pages each
const MOST = 30;                 // and no more pieces than this
const TOGETHER = 8;              // repositories asked about in one question; timed on 88: one each took 5.1 s, 8 together 2.3 s
const DAY = 864e5;

const iso = ms => new Date(ms).toISOString().slice(0, 10) + 'T00:00:00Z';

/**
 * Cut a window into whole-day ranges, newest first.
 * @param {string} since @param {string} until  midnight UTC timestamps
 * @param {number} pieces
 * @returns {[string, string][]}  touching ranges that cover the window; fewer than asked when there are not enough days
 */
export function cut(since, until, pieces) {
  const from = Date.parse(since), days = Math.round((Date.parse(until) - from)/DAY), n = Math.min(pieces, days);
  const edges = Array.from({length: n + 1}, (_, i) => Math.round(days*i/n));
  return edges.slice(1).map((edge, i) => [iso(from + edges[i]*DAY), iso(from + edge*DAY)]).reverse();
}

/**
 * Read all the repositories.
 * @param {{since: string, until: string, repos: {id: string}[]}} profile
 * @param {(ask: {repos: string[], since: string, until: string, cursor: string | null}) => Promise<({total: number, rows: [number, string, string][], next: string | null} | null)[]>} page
 *   fetches one page for each repository asked about (null: GitHub will not show it), with its own retries; an error it throws with `fatal` set ends the whole reading
 * @param {{workers: number, onRows?: (repo: string, rows: [number, string, string][], read: number, total: number) => void, onDone?: (repo: string) => void}} options
 *   onRows gets only commits not seen before in that repository
 * @returns {Promise<{rows: Map<string, [number, string, string][]>, unread: string[], partly: string[]}>}
 *   unread: nothing could be read; partly: some pages could not
 */
export async function readAll(profile, page, {workers, onRows, onDone}) {
  const {since, until} = profile, ids = profile.repos.map(r => r.id), queue = [];
  for (let i = 0; i < ids.length; i += TOGETHER) queue.push({repos: ids.slice(i, i + TOGETHER), since, until, cursor: null, whole: true});
  const state = new Map(ids.map(id => [id, {open: 1, seen: new Set(), rows: [], total: 0, failed: false}]));
  let fatal = null, busy = 0, wake = [];
  const rouse = () => { const all = wake; wake = []; all.forEach(f => f()); };

  /** Take in one repository's page. @returns {object[]} what is still to ask about it */
  function take(id, ask, answer) {
    const repo = state.get(id);
    if (ask.whole) repo.total = Math.max(repo.total, answer.total);
    const fresh = answer.rows.filter(([, oid]) => !repo.seen.has(oid) && repo.seen.add(oid));
    for (const row of fresh) repo.rows.push(row);
    onRows?.(id, fresh, repo.seen.size, repo.total);
    if (!answer.next) return [];
    const parts = !ask.cursor && answer.total > SPLIT ? cut(ask.since, ask.until, Math.min(MOST, Math.ceil(answer.total/PIECE))) : [];
    if (parts.length > 1) return parts.map(([from, to]) => ({repos: [id], since: from, until: to, cursor: null}));
    return [{...ask, repos: [id], whole: false, cursor: answer.next}];
  }
  const close = id => { if (--state.get(id).open === 0) onDone?.(id); };

  async function worker() {
    while (!fatal) {
      const ask = queue.shift();
      if (!ask) {
        if (!busy) return;                                   // nothing waiting and nobody who could add more
        await new Promise(f => wake.push(f));
        continue;
      }
      const wanted = ask.repos;
      busy++;
      try {
        const answers = await page({repos: wanted, since: ask.since, until: ask.until, cursor: ask.cursor});
        wanted.forEach((id, i) => {
          if (!answers[i]) { state.get(id).failed = true; return; }
          const more = take(id, ask, answers[i]);
          state.get(id).open += more.length;
          queue.unshift(...more);                              // a big repository is finished first: it is what the wait is made of
        });
        ask.repos.forEach(close);
      } catch (error) {
        if (error.fatal) fatal = error;
        else if (wanted.length > 1) queue.unshift(...wanted.map(id => ({...ask, repos: [id]})));     // one of them may be the trouble: ask about each alone
        if (error.fatal || wanted.length === 1) { for (const id of wanted) state.get(id).failed = true; wanted.forEach(close); }
      }
      busy--;
      rouse();
    }
    rouse();
  }
  await Promise.all(Array.from({length: workers}, worker));
  if (fatal) throw fatal;
  const read = [...state].filter(([, s]) => !s.failed || s.rows.length), failed = [...state].filter(([, s]) => s.failed);
  return {rows: new Map(read.map(([id, s]) => [id, s.rows])), unread: failed.filter(([, s]) => !s.rows.length).map(([id]) => id), partly: failed.filter(([, s]) => s.rows.length).map(([id]) => id)};
}
