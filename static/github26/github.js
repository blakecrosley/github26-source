// Asks GitHub for the visitor's year, from this page straight to api.github.com. Nothing read here passes
// through the site's server: the Network tab shows every request and every answer. The queries are the
// ones printed on the page. The token is held in this module's memory, for as long as the reading takes.
const API = 'https://api.github.com/graphql';
const YEAR = 2026;               // the film is about this year, whenever it is watched
const MAX_REPOS = 1000;          // repositories listed for one visitor
const MAX_STREAK_YEARS = 10;     // how far back an unbroken streak is followed
const TRIES = 4;                 // for one question, before it is given up
const DAY = 864e5;

export class GitHubError extends Error {
  /** @param {string} message @param {{gone?: boolean, spent?: boolean, heavy?: boolean}} [what]  the access is over; the hourly limit is; the question was too much for one answer */
  constructor(message, what = {}) { super(message); Object.assign(this, {gone: false, spent: false, heavy: false}, what); this.fatal = this.gone || this.spent; }
}

// ---- who signed a commit
// Each assistant by the names and addresses its own tools write. A person called Devin or Claude is a person.
const TRAILER = /^co-authored-by:[^\S\n]*(.*?)[^\S\n]*<([^>\n]*)>[^\S\n]*\r?$/gim;
const CLAUDE_MODEL = /claude\s+(fable|mythos|opus|sonnet|haiku)\s+([\d.]+)/i;
const CLAUDE = /^claude\s+(?:code|fable|mythos|opus|sonnet|haiku)\b/i;          // the bare name needs Anthropic's address beside it
const SIGNERS = [
  ['Copilot', /^(?:github\s+)?copilot\b/i, /copilot/i], ['Cursor', /^cursor(?:\s+agent|\s*\[bot\])?$|^cursoragent$/i, /@cursor\.(?:com|sh)$/i],
  ['Codex', /^(?:openai\s+)?codex\b|^gpt-|^chatgpt\b/i, /@openai\.com$|codex/i], ['Gemini', /^gemini\b|google-labs-jules|gemini-code-assist/i, /google-labs-jules|gemini-code-assist/i],
  ['Devin', /devin-ai|^devin\s+ai$/i, /devin-ai|@cognition(?:-labs)?\.(?:ai|com)$|@devin\.ai$/i], ['Aider', /^aider\b/i, /@aider\.chat$/i],
  ['Amp', /^amp$/i, /@ampcode\.com$/i], ['Windsurf', /^windsurf\b|^codeium\b/i, /@(?:windsurf|codeium)\.com$/i]];
/**
 * Name the AI that signed a commit. A signature is a Co-authored-by line; a person named in one is
 * not reported, because their name is theirs.
 * @param {string} message  the commit message, which is dropped once this has looked at it
 * @returns {string}  "Opus 4.5"; "Claude" when no version is given; another assistant's name; or ''
 */
export function signer(message) {
  for (const [, name, address] of (message || '').matchAll(TRAILER)) {
    if (CLAUDE.test(name) || /@anthropic\.com$/i.test(address)) {
      const model = CLAUDE_MODEL.exec(name);
      return model ? model[1][0].toUpperCase() + model[1].slice(1).toLowerCase() + ' ' + model[2].replace(/\.+$/, '') : 'Claude';
    }
    for (const [label, named, addressed] of SIGNERS) if (named.test(name) || addressed.test(address)) return label;
  }
  return '';
}

const wait = ms => new Promise(done => setTimeout(done, ms));
const iso = ms => new Date(ms).toISOString().slice(0, 10);

/**
 * A visitor's way to GitHub.
 * @param {{token: string, user: string, login: string}} access  from /api/github26/v1/access
 * @param {{calendar: string, repos: string, history: string}} queries  as printed on the page
 * @param {{fetch?: typeof fetch, pause?: (ms: number) => Promise<void>, now?: () => number, onWait?: (seconds: number) => void}} [with_]  onWait is told when GitHub asks for a rest
 */
export function github({token, user, login}, queries, {fetch: send = globalThis.fetch.bind(globalThis), pause = wait, now = Date.now, onWait} = {}) {
  /** Ask one question, again if the answer was lost or GitHub is busy. @returns {Promise<object>} its `data` */
  async function ask(query, variables) {
    for (let attempt = 1; ; attempt++) {
      let problem, rest = 600*2**(attempt - 1)*(.75 + Math.random()*.5);
      try {
        const response = await send(API, {method: 'POST', headers: {Authorization: 'Bearer ' + token, 'Content-Type': 'application/json'}, body: JSON.stringify({query, variables}),
          credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer'});
        if (response.status === 401) throw new GitHubError('GitHub no longer accepts this sign-in.', {gone: true});
        const limited = response.status === 403 || response.status === 429;
        if (limited && response.headers.get('x-ratelimit-remaining') === '0') throw spent(response);
        if (limited) {                                        // "slow down", and not "no": GitHub says for how long
          const seconds = Math.min(90, Number(response.headers.get('retry-after')) || 15*attempt);
          rest = seconds*1000;
          onWait?.(seconds);
          problem = new GitHubError('GitHub asked for a pause and then did not answer.');
        } else if (response.status >= 500) problem = new GitHubError('GitHub is having trouble answering (' + response.status + ').', {heavy: true});
        else if (!response.ok) throw new GitHubError('GitHub answered ' + response.status + '.');
        else {
          const body = await response.json();
          const kinds = (body?.errors || []).map(e => e?.type || '');
          if (kinds.includes('RATE_LIMITED') || kinds.includes('RATE_LIMIT')) throw spent(response);
          // Beside good data, "not found" and "not yours to see" are answers about one repository. Anything else is a failure:
          // let through, it would pass for "no commits".
          if (body?.data && kinds.every(kind => ['NOT_FOUND', 'FORBIDDEN'].includes(kind))) {
            // An error inside one repository names it by its place in the list: that one is not empty, it is not ours to see.
            for (const {path} of body.errors || []) if (path?.[0] === 'nodes' && Array.isArray(body.data.nodes)) body.data.nodes[path[1]] = null;
            return body.data;
          }
          problem = new GitHubError('GitHub could not answer the question.', {heavy: true});
        }
      } catch (error) {
        if (error instanceof GitHubError) throw error;
        problem = new GitHubError(globalThis.navigator?.onLine === false ? 'You are offline.' : 'GitHub could not be reached. A network or a browser extension may be blocking api.github.com.');
      }
      if (attempt >= TRIES || (problem.heavy && variables.repos?.length > 1)) throw problem;       // a heavy question is cut up, not repeated
      await pause(rest);
    }
  }
  function spent(response) {
    const reset = Number(response.headers.get('x-ratelimit-reset')), minutes = reset ? Math.max(1, Math.ceil((reset*1000 - Date.now())/6e4)) : 60;
    return new GitHubError('GitHub’s hourly limit for your account is used up, perhaps by another tool of yours. It comes back in ' + minutes + (minutes === 1 ? ' minute.' : ' minutes.'), {spent: true});
  }
  const days = data => data.viewer.contributionsCollection.contributionCalendar.weeks.flatMap(w => w.contributionDays.map(d => [d.date, d.contributionCount, d.weekday]));

  return {
    /**
     * The calendar of 2026 as far as it has come, and the repositories to read. When every day of it has a
     * contribution, earlier years are read until the streak's first day is found.
     * @returns {Promise<{login: string, calendar: [string, number, number][], before: number, since: string, until: string, today: string, repos: {id: string, name: string, owner: string, private: boolean}[], more_repos: boolean}>}
     */
    async profile() {
      const here = new Date(now()), today = here.getFullYear() + '-' + String(here.getMonth() + 1).padStart(2, '0') + '-' + String(here.getDate()).padStart(2, '0');
      const last = [today, iso(now())].sort()[1];             // GitHub's day and the visitor's can differ by one
      const calendar = days(await ask(queries.calendar, {from: YEAR + '-01-01T00:00:00Z', to: YEAR + '-12-31T23:59:59Z'})).filter(([d]) => d.startsWith(YEAR + '-') && d <= last);
      if (!calendar.length) throw new GitHubError('GitHub returned an empty calendar.');
      const since = iso(Date.parse(calendar[0][0]) - DAY) + 'T00:00:00Z', until = iso(Date.parse(calendar.at(-1)[0]) + 2*DAY) + 'T00:00:00Z';   // a day either side, so no local day is lost to UTC
      const [before, listed] = await Promise.all([this.before(calendar, today), this.repositories(since)]);
      return {login, calendar, before, since, until, today, ...listed};
    },
    /** Days of unbroken streak before the calendar's first day. Today may still be empty: it is not over. */
    async before(calendar, today) {
      const over = calendar.at(-1)[0] < today ? calendar : calendar.slice(0, -1);
      let unbroken = over.length > 0 && over.every(([, n]) => n > 0), first = Date.parse(calendar[0][0]), count = 0;
      for (let years = 0; unbroken && years < MAX_STREAK_YEARS; years++) {
        const to = first - DAY, from = to - 364*DAY;
        const earlier = days(await ask(queries.calendar, {from: iso(from) + 'T00:00:00Z', to: iso(to) + 'T23:59:59Z'})).filter(([d]) => d >= iso(from) && d <= iso(to));
        const gap = earlier.findLastIndex(([, n]) => n === 0), run = earlier.length - 1 - gap;
        count += run;
        unbroken = earlier.length > 0 && run === earlier.length;
        first = from;
      }
      return count;
    },
    /** Repositories pushed to inside the window, latest first. */
    async repositories(since) {
      const repos = [];
      for (let cursor = null; ;) {
        const page = (await ask(queries.repos, {cursor})).viewer.repositories;
        for (const node of page.nodes) {
          if (!node?.pushedAt) continue;                       // never pushed to: nothing to read, and it says nothing about the rest
          if (node.pushedAt < since) return {repos, more_repos: false};
          if (repos.length === MAX_REPOS) return {repos, more_repos: true};
          repos.push({id: node.id, name: node.name, owner: node.owner.login, private: Boolean(node.isPrivate)});
        }
        if (!page.pageInfo.hasNextPage) return {repos, more_repos: false};
        cursor = page.pageInfo.endCursor;
      }
    },
    /**
     * One page of the visitor's own commits in each of some repositories.
     * @param {{repos: string[], since: string, until: string, cursor: string | null}} question  a cursor belongs to one repository
     * @returns {Promise<({total: number, rows: [number, string, string][], next: string | null} | null)[]>}  in the order asked:
     *   [unix seconds, first 12 of the commit id, signer]; an empty repository has no rows, and one GitHub will not show is null
     */
    async commits({repos, since, until, cursor}) {
      const {nodes} = await ask(queries.history, {repos, author: user, since, until, cursor});
      return repos.map((_, i) => {
        if (!nodes?.[i]) return null;
        const history = nodes[i].defaultBranchRef?.target?.history;
        if (!history) return {total: 0, rows: [], next: null};
        const rows = (history.nodes || []).filter(n => n?.authoredDate).map(n => [Math.floor(Date.parse(n.authoredDate)/1000), String(n.oid).slice(0, 12), signer(n.message)]);              // the message goes no further than this line
        return {total: history.totalCount || 0, rows, next: history.pageInfo?.hasNextPage ? history.pageInfo.endCursor : null};
      });
    },
    /** Let go of the token. */
    forget() { token = ''; }
  };
}
