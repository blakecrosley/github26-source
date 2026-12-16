"""Signing in to GitHub for /github26, the year-in-commits film, and giving the access back.

The visitor's commits are never read here. Their browser asks GitHub for them
directly (static/github26/github.js), with the four queries below, which the page
prints. What this server does, in order:

  * sends the visitor to GitHub and trades the code that comes back for a token;
  * asks GitHub whose token it is;
  * seals the token (AES-256-GCM) in an httpOnly cookie, and hands it to the one
    browser tab that signed in;
  * when that tab has read the year, deletes the site's authorization at GitHub.

Nothing is written to disk or to a database. The site's request log records that
a /api/github26/ request was made (path, address, status), never its query string
or body, so no sign-in code is logged.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import json
import logging
import os
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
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
TIMEOUT = httpx.Timeout(25.0, connect=8.0)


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
        proof: A random value also given to the tab that signed in, and to
            nothing else. The token is handed over only to who shows it, so
            neither a copied cookie nor a script on another page is enough.
        left: A digest of the token that was given back, when GitHub had not
            confirmed it yet.
        pending: They have signed in and not picked any repositories yet, so
            they do not count as signed in.
        at: When the visitor signed in, in Unix seconds.
    """

    token: str
    user_id: str
    login: str
    private: bool = False
    proof: str = ""
    left: str = ""
    pending: bool = False
    at: float = field(default=0, compare=False)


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
                       "k": session.proof, "o": session.left, "w": session.pending, "at": int(time.time() if now is None else now)})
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
        return Session(token=data["t"], user_id=data["u"], login=data["l"], private=bool(data.get("p", True)),
                       proof=str(data.get("k", "")), left=str(data.get("o", "")), pending=bool(data.get("w")), at=data["at"])      # cookies from before there were two apps
    except (InvalidTag, binascii.Error, ValueError, KeyError, TypeError):
        return None


POOLS, POOL_SIZE = 16, 8        # sets of connections to GitHub, and how many each holds


class _Pools:
    """Connections kept open to GitHub, shared by every sign-in.

    Making a client costs this process some 7 ms, most of it reading
    certificates, and a sign-in asks GitHub three things, so clients are kept.
    httpx walks its whole pool on every request, so one large pool slows down as
    it fills: these are many small ones, each request taking the quietest.

    Each request carries its own credentials, and the clients refuse cookies, so
    nothing of one visitor's goes with another's.
    """

    def __init__(self) -> None:
        self.loop, self.made_by = asyncio.get_running_loop(), httpx.AsyncClient
        self.clients = [httpx.AsyncClient(
            timeout=TIMEOUT, limits=httpx.Limits(max_connections=POOL_SIZE, max_keepalive_connections=POOL_SIZE, keepalive_expiry=30),
            cookies=CookieJar(policy=DefaultCookiePolicy(allowed_domains=[]))) for _ in range(POOLS)]
        self.busy = [0] * POOLS


_pools: _Pools | None = None


@asynccontextmanager
async def connection() -> AsyncIterator[httpx.AsyncClient]:
    """Lend the quietest set of connections for one request.

    Yields:
        The client to send with. It stays open.
    """
    global _pools
    if _pools is None or _pools.loop is not asyncio.get_running_loop() or _pools.made_by is not httpx.AsyncClient:
        _pools = _Pools()
    pools, i = _pools, min(range(POOLS), key=_pools.busy.__getitem__)
    pools.busy[i] += 1
    try:
        yield pools.clients[i]
    finally:
        pools.busy[i] -= 1


async def exchange_code(code: str, client_id: str, client_secret: str, redirect_uri: str, verifier: str | None = None) -> str:
    """Trade the sign-in code for a user access token.

    Args:
        code: The ``code`` GitHub sent to the callback.
        client_id: The GitHub App's client id.
        client_secret: The GitHub App's client secret.
        redirect_uri: The callback URL the sign-in started with.
        verifier: The PKCE code verifier, when the sign-in started with a challenge.

    Returns:
        The access token.

    Raises:
        GitHubError: GitHub refused the code (400), has no sign-ins left for
            the app (429), or did not answer (502).
    """
    try:
        async with connection() as client:
            r = await client.post(
                TOKEN_URL,
                data={"client_id": client_id, "client_secret": client_secret, "code": code, "redirect_uri": redirect_uri,
                      **({"code_verifier": verifier} if verifier else {})},
                headers={"Accept": "application/json", "User-Agent": USER_AGENT},
            )
        if r.status_code in (403, 429):
            raise GitHubError("GitHub has no more sign-ins for this app at the moment", 429)
        if r.status_code >= 500:
            raise GitHubError(f"GitHub did not complete the sign-in ({r.status_code})")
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
        async with connection() as client:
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
        async with connection() as client:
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
  $repos: [ID!]!
  $author: ID!
  $since: GitTimestamp!
  $until: GitTimestamp!
  $cursor: String
) {
  nodes(ids: $repos) {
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
    ("Your own commits in those repositories", _HISTORY.strip()),
)


async def open_session(token: str, proof: str = "") -> Session:
    """Look up who a fresh token belongs to.

    Args:
        token: The access token from exchange_code.
        proof: What the tab that signed in will show to be handed the token.

    Returns:
        The session to seal into the cookie.

    Raises:
        GitHubError: GitHub refused the token or did not answer.
    """
    try:
        async with connection() as client:
            r = await client.post(GRAPHQL_URL, json={"query": _VIEWER}, headers={"Authorization": f"Bearer {token}", "User-Agent": USER_AGENT})
        viewer = (r.json().get("data") or {}).get("viewer") or {} if r.status_code == 200 else {}
    except (httpx.HTTPError, ValueError, AttributeError) as e:
        raise GitHubError(f"GitHub did not say whose sign-in this is ({type(e).__name__})") from e
    if not viewer.get("id") or not viewer.get("login"):
        raise GitHubError("GitHub did not say whose sign-in this is")
    return Session(token=token, user_id=viewer["id"], login=viewer["login"], proof=proof)
