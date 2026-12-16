"""GitHub reads for /github26, the year-in-commits film.

A visitor signs in through the site's GitHub App. Their token never reaches
page script: it is sealed (AES-256-GCM) inside an httpOnly cookie, and the routes
in app/routes/github26.py run a fixed set of GraphQL queries with it.

What is read, and what is kept:
  * the contribution calendar (a count per day);
  * the repositories the token can see that were pushed to inside the window;
  * for each, the visitor's own commits on the default branch: time, a short
    id, and which AI signed the commit, if any.

Commit messages are read only to find a ``Co-authored-by`` trailer and are
dropped here; nothing is written to disk or to a database. The site's request
log records that a /api/github26/ request was made (path, address, status),
never its query string or body, so no repository id or sign-in code is logged.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import datetime as dt
import json
import logging
import os
import re
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from http.cookiejar import CookieJar, DefaultCookiePolicy

import httpx
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

GRAPHQL_URL = "https://api.github.com/graphql"
AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
TOKEN_URL = "https://github.com/login/oauth/access_token"
INSTALLATIONS_URL = "https://api.github.com/user/installations"
REVOKE_URL = "https://api.github.com/applications/{client_id}/token"
GRANT_URL = "https://api.github.com/applications/{client_id}/grant"
USER_AGENT = "blakecrosley.com-github26"

logger = logging.getLogger(__name__)

SESSION_SECONDS = 3600          # the sealed cookie is refused after this long
MAX_REPOS = 300                 # repositories listed for one visitor
MAX_STREAK_YEARS = 10           # how far back an unbroken streak is followed
PAGE = 100                      # GraphQL page size (the API's maximum)
TIMEOUT = httpx.Timeout(25.0, connect=8.0)
# Sets of connections to GitHub, shared by everybody, and how many each holds.
LANES, LANE_WIDTH = 8, 5

_NODE_ID = re.compile(r"[A-Za-z0-9_=\-]{4,200}")
_CURSOR = re.compile(r"[A-Za-z0-9+/=_ \-]{1,300}")
_TRAILER = re.compile(r"^co-authored-by:\s*(.*?)\s*<([^>\n]*)>\s*$", re.IGNORECASE | re.MULTILINE)
_CLAUDE_MODEL = re.compile(r"claude\s+(fable|mythos|opus|sonnet|haiku)\s+([\d.]+)", re.IGNORECASE)

# Other assistants that sign commits, matched in the trailer's name or address.
_SIGNERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Copilot", re.compile(r"copilot", re.IGNORECASE)),
    ("Cursor", re.compile(r"cursor", re.IGNORECASE)),
    ("Codex", re.compile(r"codex|openai|\bgpt\b|gpt-", re.IGNORECASE)),
    ("Gemini", re.compile(r"gemini|google-labs-jules|\bjules\b", re.IGNORECASE)),
    ("Devin", re.compile(r"devin", re.IGNORECASE)),
    ("Aider", re.compile(r"\baider\b", re.IGNORECASE)),
    ("Amp", re.compile(r"ampcode|^amp$", re.IGNORECASE)),
    ("Windsurf", re.compile(r"windsurf|codeium", re.IGNORECASE)),
)


class GitHubError(RuntimeError):
    """GitHub refused a request, or answered with something unusable.

    Attributes:
        status: The HTTP status the route should answer with.
    """

    def __init__(self, message: str, status: int = 502):
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class Session:
    """What the sealed cookie holds.

    Attributes:
        token: The visitor's GitHub user access token; empty once their year
            is read and the site has given its access back.
        user_id: Their GraphQL node id, used to filter commit history.
        login: Their GitHub login, shown on the page.
        private: Whether the token is from the app that can be given private
            repositories, and not the one that only signs people in.
    """

    token: str
    user_id: str
    login: str
    private: bool = False


def _cipher(key: str) -> AESGCM:
    """Build the cookie cipher.

    Args:
        key: GITHUB26_COOKIE_KEY: 32 random bytes, URL-safe base64.

    Returns:
        An AES-256-GCM cipher.

    Raises:
        ValueError: The key is not 32 bytes of base64.
    """
    try:
        raw = base64.urlsafe_b64decode(key.encode())
    except (binascii.Error, ValueError) as e:
        raise ValueError("GITHUB26_COOKIE_KEY is not URL-safe base64") from e
    if len(raw) != 32:
        raise ValueError("GITHUB26_COOKIE_KEY must decode to 32 bytes")
    return AESGCM(raw)


def seal(session: Session, key: str, now: float | None = None) -> str:
    """Encrypt a session for the cookie.

    Args:
        session: The session to store.
        key: GITHUB26_COOKIE_KEY.
        now: The time to stamp it with, in Unix seconds (default: the clock).

    Returns:
        The cookie value: a fresh 12-byte nonce and the ciphertext, base64.

    Raises:
        ValueError: The key is malformed.
    """
    body = json.dumps({"t": session.token, "u": session.user_id, "l": session.login, "p": session.private,
                       "at": int(time.time() if now is None else now)})
    nonce = os.urandom(12)
    return base64.urlsafe_b64encode(nonce + _cipher(key).encrypt(nonce, body.encode(), None)).decode()


def unseal(value: str | None, key: str, now: float | None = None) -> Session | None:
    """Decrypt the cookie.

    Args:
        value: The cookie value, if the request carried one.
        key: GITHUB26_COOKIE_KEY.
        now: The time to judge its age against (default: the clock).

    Returns:
        The session, or None when the cookie is missing, forged, damaged or
        older than SESSION_SECONDS.

    Raises:
        ValueError: The key is malformed.
    """
    if not value:
        return None
    cipher = _cipher(key)
    try:
        raw = base64.urlsafe_b64decode(value.encode())
        data = json.loads(cipher.decrypt(raw[:12], raw[12:], None))
        age = (time.time() if now is None else now) - data["at"]
        if not 0 <= age <= SESSION_SECONDS:
            return None
        return Session(token=data["t"], user_id=data["u"], login=data["l"], private=bool(data.get("p", True)))      # cookies from before there were two apps
    except (InvalidTag, binascii.Error, ValueError, KeyError, TypeError):
        return None


def signer(message: str) -> str:
    """Name the AI that signed a commit.

    A signature is a ``Co-authored-by`` trailer. A person named there is not
    reported: the film shows assistants only, and another person's name is
    theirs.

    Args:
        message: The full commit message.

    Returns:
        A Claude model ("Opus 4.5"), "Claude" when the trailer gives no
        version, another assistant's name ("Copilot"), or "" for none.
    """
    for name, address in _TRAILER.findall(message or ""):
        if name.lower().startswith("claude") or address.lower().endswith("@anthropic.com"):
            model = _CLAUDE_MODEL.search(name)
            return f"{model.group(1).title()} {model.group(2).rstrip('.')}" if model else "Claude"
        for label, pattern in _SIGNERS:
            if pattern.search(name) or pattern.search(address):
                return label
    return ""


def valid_node_id(value: str) -> bool:
    """Return True if the text has the shape of a GraphQL node id."""
    return bool(_NODE_ID.fullmatch(value or ""))


def valid_cursor(value: str) -> bool:
    """Return True if the text has the shape of a GraphQL cursor."""
    return bool(_CURSOR.fullmatch(value or ""))


class _Lanes:
    """Connections kept open to GitHub, shared by every visitor's reads.

    One visitor's year is hundreds of requests. A connection each would spend
    more on handshakes than on reading, here and at GitHub. httpx walks its
    whole pool on every request, so one large pool slows down as it fills;
    this is many small ones, each request taking the quietest.

    Each request carries its own visitor's token, and the clients refuse
    cookies, so nothing of one visitor's answer can travel with another's
    question.
    """

    def __init__(self) -> None:
        self.loop = asyncio.get_running_loop()
        self.clients = [httpx.AsyncClient(
            timeout=TIMEOUT,
            limits=httpx.Limits(max_connections=LANE_WIDTH, max_keepalive_connections=LANE_WIDTH, keepalive_expiry=30),
            cookies=CookieJar(policy=DefaultCookiePolicy(allowed_domains=[]))) for _ in range(LANES)]
        self.busy = [0] * LANES


_lanes: _Lanes | None = None


@asynccontextmanager
async def _lane() -> AsyncIterator[httpx.AsyncClient]:
    """Lend the quietest set of connections for one request.

    Yields:
        The client to send with.

    Raises:
        GitHubError: As many reads are running as this server gives the film
            (503). A crowd waits its turn.
    """
    global _lanes
    if _lanes is None or _lanes.loop is not asyncio.get_running_loop():
        _lanes = _Lanes()
    lanes, i = _lanes, min(range(LANES), key=_lanes.busy.__getitem__)
    if lanes.busy[i] >= LANE_WIDTH:
        raise GitHubError("Many people are reading their year right now", 503)
    lanes.busy[i] += 1
    try:
        yield lanes.clients[i]
    finally:
        lanes.busy[i] -= 1


async def _post_graphql(client: httpx.AsyncClient, token: str, query: str, variables: dict) -> dict:
    """Run one GraphQL query.

    Args:
        client: The HTTP client to use.
        token: The visitor's access token.
        query: The query text. Always one of this module's constants.
        variables: Its variables.

    Returns:
        The response's ``data`` object.

    Raises:
        GitHubError: The token was refused (401), the rate limit is spent
            (429), or GitHub failed or returned errors (502).
    """
    try:
        r = await client.post(
            GRAPHQL_URL,
            json={"query": query, "variables": variables},
            headers={"Authorization": f"Bearer {token}", "User-Agent": USER_AGENT},
        )
    except httpx.HTTPError as e:
        raise GitHubError(f"GitHub did not answer ({type(e).__name__})") from e
    if r.status_code == 401:
        raise GitHubError("GitHub no longer accepts this sign-in", 401)
    if r.status_code in (403, 429) and (r.headers.get("x-ratelimit-remaining") == "0" or "retry-after" in r.headers):
        raise GitHubError("GitHub's rate limit for this account is spent; try again later", 429)
    if r.status_code != 200:
        raise GitHubError(f"GitHub answered {r.status_code}")
    try:
        body = r.json()
    except ValueError as e:
        raise GitHubError("GitHub's answer was not JSON") from e
    if not isinstance(body, dict):
        raise GitHubError("GitHub's answer was not in the expected shape")
    if body.get("errors"):
        # GitHub can send errors beside partial data. A repository the token may not read is
        # an answer (no rows); anything else would pass for "no commits" if it were let through.
        kinds = {e.get("type", "") for e in body["errors"] if isinstance(e, dict)}
        if "RATE_LIMITED" in kinds:
            raise GitHubError("GitHub's rate limit for this account is spent; try again later", 429)
        if not body.get("data") or kinds - {"NOT_FOUND", "FORBIDDEN"}:
            raise GitHubError("GitHub could not run the query")
    return body.get("data") or {}


async def exchange_code(code: str, client_id: str, client_secret: str, redirect_uri: str) -> str:
    """Trade the sign-in code for a user access token.

    Args:
        code: The ``code`` GitHub sent to the callback.
        client_id: The GitHub App's client id.
        client_secret: The GitHub App's client secret.
        redirect_uri: The callback URL the sign-in started with.

    Returns:
        The access token.

    Raises:
        GitHubError: GitHub refused the code or did not answer.
    """
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            r = await client.post(
                TOKEN_URL,
                data={"client_id": client_id, "client_secret": client_secret, "code": code, "redirect_uri": redirect_uri},
                headers={"Accept": "application/json", "User-Agent": USER_AGENT},
            )
        answer = r.json() if r.status_code == 200 else {}
        token = answer.get("access_token")
        if token and not answer.get("expires_in"):
            logger.warning("github26: GitHub gave a token that does not expire; turn on expiring user tokens for this app")
    except (httpx.HTTPError, ValueError, AttributeError) as e:
        raise GitHubError(f"GitHub did not complete the sign-in ({type(e).__name__})") from e
    if not token:
        raise GitHubError("GitHub refused the sign-in code", 400)
    return token


async def has_installation(token: str) -> bool:
    """Say whether the visitor has given the app any repositories yet.

    Args:
        token: A fresh token from the app that reads private repositories.

    Returns:
        False only when GitHub says there are none. When it cannot be asked
        the answer is True: the visitor goes on, and can add some later.
    """
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            r = await client.get(INSTALLATIONS_URL, params={"per_page": 1}, headers={
                "Accept": "application/vnd.github+json", "Authorization": f"Bearer {token}", "User-Agent": USER_AGENT})
        return r.status_code != 200 or r.json().get("total_count", 1) > 0
    except (httpx.HTTPError, ValueError, AttributeError):
        return True


async def revoke(token: str, client_id: str, client_secret: str) -> bool:
    """Ask GitHub to cancel one token, leaving the visitor's authorization of the app in place.

    For a token that a newer sign-in has replaced.

    Args:
        token: The access token to cancel.
        client_id: The GitHub App's client id.
        client_secret: The GitHub App's client secret.

    Returns:
        True if GitHub confirmed, False if it did not.
    """
    return await _cancel(REVOKE_URL, token, client_id, client_secret)


async def end_access(token: str, client_id: str, client_secret: str) -> bool:
    """Give the visitor's authorization back: every token of theirs dies and the app leaves their authorized list.

    GitHub records it in their security log, so they can check it there. To
    read again the site has to ask them again; nothing renews by itself.

    Args:
        token: Any live access token of theirs.
        client_id: The GitHub App's client id.
        client_secret: The GitHub App's client secret.

    Returns:
        True if GitHub confirmed, False if it did not.
    """
    return await _cancel(GRANT_URL, token, client_id, client_secret)


async def _cancel(url: str, token: str, client_id: str, client_secret: str) -> bool:
    """Send one of GitHub's two cancelling requests.

    Args:
        url: REVOKE_URL or GRANT_URL.
        token: The access token it is about.
        client_id: The GitHub App's client id.
        client_secret: The GitHub App's client secret.

    Returns:
        True if GitHub confirmed, False if it did not.
    """
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            r = await client.request(
                "DELETE",
                url.format(client_id=client_id),
                auth=(client_id, client_secret),
                json={"access_token": token},
                headers={"Accept": "application/vnd.github+json", "User-Agent": USER_AGENT},
            )
        return r.status_code == 204
    except httpx.HTTPError:
        return False


# One field to a line and narrow enough for a phone, because visitors read these.
_VIEWER = """
query {
  viewer {
    id
    login
  }
}"""

_CALENDAR = """
query($from: DateTime, $to: DateTime) {
  viewer {
    contributionsCollection(
      from: $from
      to: $to
    ) {
      contributionCalendar {
        weeks {
          contributionDays {
            date
            contributionCount
            weekday
          }
        }
      }
    }
  }
}"""

_REPOS = """
query($cursor: String) {
  viewer {
    repositories(
      first: 100
      after: $cursor
      isFork: false
      ownerAffiliations: [
        OWNER
        COLLABORATOR
        ORGANIZATION_MEMBER
      ]
      orderBy: {
        field: PUSHED_AT
        direction: DESC
      }
    ) {
      nodes {
        id
        name
        isPrivate
        pushedAt
        owner { login }
      }
      pageInfo {
        hasNextPage
        endCursor
      }
    }
  }
}"""

_HISTORY = """
query(
  $repo: ID!
  $author: ID!
  $since: GitTimestamp!
  $until: GitTimestamp!
  $cursor: String
) {
  node(id: $repo) {
    ... on Repository {
      defaultBranchRef {
        target {
          ... on Commit {
            history(
              first: 100
              after: $cursor
              author: {id: $author}
              since: $since
              until: $until
            ) {
              nodes {
                oid
                authoredDate
                message
              }
              totalCount
              pageInfo {
                hasNextPage
                endCursor
              }
            }
          }
        }
      }
    }
  }
}"""


# Every query this feature sends to GitHub, in the order a visit uses them. The page prints
# them under "The exact questions we ask GitHub", so what is shown is what is run.
QUERIES: tuple[tuple[str, str], ...] = (
    ("Who signed in", _VIEWER.strip()),
    ("Your contribution calendar", _CALENDAR.strip()),
    ("The repositories you pushed to", _REPOS.strip()),
    ("Your own commits in one repository", _HISTORY.strip()),
)


async def open_session(token: str) -> Session:
    """Look up who a fresh token belongs to.

    Args:
        token: The access token from exchange_code.

    Returns:
        The session to seal into the cookie.

    Raises:
        GitHubError: GitHub refused the token or did not answer.
    """
    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        viewer = (await _post_graphql(client, token, _VIEWER, {})).get("viewer") or {}
    if not viewer.get("id") or not viewer.get("login"):
        raise GitHubError("GitHub did not say whose sign-in this is")
    return Session(token=token, user_id=viewer["id"], login=viewer["login"])


def _days(data: dict) -> list[list]:
    """Flatten a calendar answer into [date, count, weekday] rows (weekday 0 = Sunday)."""
    weeks = data["viewer"]["contributionsCollection"]["contributionCalendar"]["weeks"]
    return [[d["date"], d["contributionCount"], d["weekday"]] for w in weeks for d in w["contributionDays"]]


async def _read_profile(session: Session) -> dict:
    """Do fetch_profile's reading; an answer in an unexpected shape raises KeyError or TypeError.

    Read the calendar and the list of repositories to scan.

    The window is GitHub's own last year of contributions. When every day of
    it has a contribution, earlier years are read until the streak's first
    day is found (at most MAX_STREAK_YEARS back).

    Args:
        session: The visitor's session.

    Returns:
        ``{"login", "calendar": [[date, count, weekday], ...], "before": days
        of unbroken streak before the calendar's first day, "since", "until":
        the ISO timestamps commit history is read between, "repos": [{"id",
        "name", "owner", "private"}], "more_repos": whether the list was cut
        at MAX_REPOS}``.

    Raises:
        GitHubError: GitHub refused a query or did not answer.
    """
    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        calendar = _days(await _post_graphql(client, session.token, _CALENDAR, {}))
        if not calendar:
            raise GitHubError("GitHub returned an empty calendar")

        # Today may still be empty; a streak is not broken by a day that has not ended.
        solid = [n > 0 for _, n, _ in calendar]
        unbroken = all(solid[:-1]) and len(calendar) > 1
        before = 0
        first = dt.date.fromisoformat(calendar[0][0])
        years = 0
        while unbroken and years < MAX_STREAK_YEARS:
            to = first - dt.timedelta(days=1)
            start = to - dt.timedelta(days=364)
            data = await _post_graphql(client, session.token, _CALENDAR, {
                "from": f"{start.isoformat()}T00:00:00Z", "to": f"{to.isoformat()}T23:59:59Z"})
            earlier = [d for d in _days(data) if start.isoformat() <= d[0] <= to.isoformat()]
            run = 0
            for _, n, _ in reversed(earlier):
                if n == 0:
                    break
                run += 1
            before += run
            unbroken = bool(earlier) and run == len(earlier)
            first = start
            years += 1

        # A day either side of the calendar, so a commit made late on its last
        # local day or early on its first is not lost to the UTC boundary.
        since = (dt.date.fromisoformat(calendar[0][0]) - dt.timedelta(days=1)).isoformat() + "T00:00:00Z"
        until = (dt.date.fromisoformat(calendar[-1][0]) + dt.timedelta(days=2)).isoformat() + "T00:00:00Z"

        repos: list[dict] = []
        cursor = None
        more = False
        while True:
            page = (await _post_graphql(client, session.token, _REPOS, {"cursor": cursor}))["viewer"]["repositories"]
            stale = False
            for node in page["nodes"]:
                if not node.get("pushedAt"):
                    continue            # never pushed to: nothing to read, and it says nothing about the rest
                if node["pushedAt"] < since:
                    stale = True        # ordered by last push: everything after this is older
                    break
                if len(repos) == MAX_REPOS:
                    more = True
                    break
                repos.append({"id": node["id"], "name": node["name"], "owner": node["owner"]["login"],
                              "private": bool(node["isPrivate"])})
            if stale or more or not page["pageInfo"]["hasNextPage"]:
                break
            cursor = page["pageInfo"]["endCursor"]

    return {"login": session.login, "calendar": calendar, "before": before, "since": since, "until": until,
            "repos": repos, "more_repos": more}


async def fetch_profile(session: Session) -> dict:
    """Read the calendar and the list of repositories to scan.

    Args:
        session: The visitor's session.

    Returns:
        The profile, as _read_profile describes it.

    Raises:
        GitHubError: GitHub refused a query, did not answer, or answered in a
            shape this code does not know.
    """
    try:
        return await _read_profile(session)
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        raise GitHubError("GitHub's answer was not in the expected shape") from e


async def fetch_commits(session: Session, repo: str, since: str, until: str, cursor: str | None) -> dict:
    """Read one page of the visitor's own commits in one repository.

    Args:
        session: The visitor's session.
        repo: The repository's node id, from fetch_profile.
        since: Start of the window (ISO timestamp, from fetch_profile).
        until: End of the window (ISO timestamp, from fetch_profile).
        cursor: The previous page's ``next``, or None for the first page.

    Returns:
        ``{"total": commits by this author in the window, "rows": [[unix
        seconds, first 12 hex of the commit id, signer], ...], "next": cursor
        for the following page or None}``. A repository with no default
        branch, or one the token cannot read, returns no rows.

    Raises:
        GitHubError: GitHub refused the query or did not answer.
    """
    async with _lane() as client:
        data = await _post_graphql(client, session.token, _HISTORY, {
            "repo": repo, "author": session.user_id, "since": since, "until": until, "cursor": cursor})
    try:
        history = data["node"]["defaultBranchRef"]["target"]["history"]
    except (KeyError, TypeError):
        return {"total": 0, "rows": [], "next": None}
    if not isinstance(history, dict):
        return {"total": 0, "rows": [], "next": None}
    rows = []
    for node in history.get("nodes") or []:
        try:
            when = dt.datetime.fromisoformat(node["authoredDate"].replace("Z", "+00:00"))
        except (KeyError, ValueError, AttributeError):
            continue
        rows.append([int(when.timestamp()), str(node.get("oid", ""))[:12], signer(node.get("message") or "")])
    info = history.get("pageInfo") or {}
    return {"total": int(history.get("totalCount") or 0), "rows": rows,
            "next": info.get("endCursor") if info.get("hasNextPage") else None}
