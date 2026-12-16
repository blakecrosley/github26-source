"""/github26: a film of one year of a visitor's GitHub commits.

Pages (``page_router``):
    GET  /github26, /{locale}/github26   the page (same page in every locale)
    GET  /github26/{name}/{code}         the page, opened from a number someone shared
    GET  /github26/{name}/{code}.jpg     that link's preview picture

Sign-in, shaped by OAuth (``api_router``):
    GET  /api/github26/login             start sign-in with the site's GitHub App
    GET  /api/github26/callback          finish it; seals the token in a cookie

JSON, in the site envelope (``api_router``):
    GET  /api/github26/v1/session        is sign-in available, and who is signed in
    GET  /api/github26/v1/profile        calendar + repositories to scan
    POST /api/github26/v1/commits        one page of one repository's commits (ids in the body, out of every log)
    POST /api/github26/v1/release        the year is read: end the access, keep who it was for the share links
    POST /api/github26/v1/logout         end the access, clear the cookie

The sign-in and data routes sit under /api/ because the locale-redirect worker
leaves /api/ alone; a redirect in the middle of sign-in would drop the state.
Nothing is stored: the token lives in the visitor's own cookie (sealed, until
their year is read, an hour at most) and every answer is ``no-store``. See app/github26.py for what
is read from GitHub.
"""
from __future__ import annotations

import hmac
import logging
import secrets
from dataclasses import replace
from typing import Literal
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field

from app import github26 as gh
from app import github26_card as cards
from app.github26_show import coloured
from app.config import settings
from app.i18n.config import SUPPORTED_LOCALES
from app.security.rate_limit import InMemoryRateLimiter, get_client_ip

logger = logging.getLogger(__name__)


class _NoQueryInAccessLog(logging.Filter):
    """Keep this feature's query strings out of uvicorn's access log.

    The sign-in callback's query holds GitHub's one-time code. uvicorn logs
    the full request target; this trims it to the path for /api/github26/.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str) and args[2].startswith("/api/github26/"):
            record.args = (*args[:2], args[2].split("?", 1)[0], *args[3:])
        return True


logging.getLogger("uvicorn.access").addFilter(_NoQueryInAccessLog())

page_router = APIRouter()
api_router = APIRouter(prefix="/api/github26")

COOKIE = "gh26"
STATE_COOKIE = "gh26_state"
COOKIE_PATH = "/api/github26"
CANONICAL = "https://blakecrosley.com"
PRIVATE_STATE = "p."             # how a sign-in state says it went to the app for private repositories
NO_STORE = {"Cache-Control": "no-store, no-cache, private"}

# One film is a few hundred page reads. The limits stop a script from using
# the routes as a GitHub proxy; a person never reaches them.
_limiter = InMemoryRateLimiter()
LOGIN_LIMIT_PER_MINUTE = 10
PROFILE_LIMIT_PER_MINUTE = 12
COMMITS_LIMIT_PER_MINUTE = 900
LINKS_LIMIT_PER_MINUTE = 30
CARD_LIMIT_PER_MINUTE = 60          # preview pictures one address may ask to have drawn


class SessionState(BaseModel):
    """Whether sign-in works here and who is signed in."""

    configured: bool
    login: str | None
    private: bool
    access: bool = Field(description="Whether the site can still read this visitor's GitHub; false once it has given its access back")


class Repo(BaseModel):
    """One repository to scan."""

    id: str
    name: str
    owner: str
    private: bool


class Profile(BaseModel):
    """The calendar and the repositories to scan (see github26.fetch_profile)."""

    login: str
    calendar: list[tuple[str, int, int]]
    before: int
    since: str
    until: str
    repos: list[Repo]
    more_repos: bool


class CommitPage(BaseModel):
    """One page of commits: rows are [unix seconds, short id, signer]."""

    total: int
    rows: list[tuple[int, str, str]]
    next: str | None


class CommitsQuery(BaseModel):
    """Which page of which repository to read."""

    repo: str = Field(max_length=200)
    since: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}T00:00:00Z$")
    until: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}T00:00:00Z$")
    cursor: str | None = Field(None, max_length=300)


class LoggedOut(BaseModel):
    """Whether GitHub confirmed the access is over."""

    revoked: bool


class Number(BaseModel):
    """One number a visitor may want to share."""

    kind: Literal["days", "commits", "in-a-day", "active-days", "contributions", "contributions-in-a-day"]
    number: int = Field(ge=1, le=cards.MOST)


class LinksQuery(BaseModel):
    """The numbers on the visitor's last card."""

    numbers: list[Number] = Field(min_length=1, max_length=len(cards.KINDS))


class Links(BaseModel):
    """Each number's own address under /github26/, in the order asked."""

    links: list[str]


class LinksEnvelope(BaseModel):
    data: Links
    errors: list[str] = []


class SessionEnvelope(BaseModel):
    data: SessionState
    errors: list[str] = []


class ProfileEnvelope(BaseModel):
    data: Profile
    errors: list[str] = []


class CommitsEnvelope(BaseModel):
    data: CommitPage
    errors: list[str] = []


class LogoutEnvelope(BaseModel):
    data: LoggedOut
    errors: list[str] = []


def _limit(request: Request, bucket: str, limit: int, who: str | None = None) -> None:
    """Refuse the request with 429 when a visitor is over a limit.

    Signed-in routes pass the GitHub account as ``who``, so the limit follows
    the person and not an address many people may share.
    """
    allowed, _, reset = _limiter.check(f"{bucket}:{who or get_client_ip(request)}", limit)
    if not allowed:
        raise HTTPException(429, f"More than {limit} requests a minute",
                            headers={"Retry-After": str(reset), **NO_STORE})


def _app(private: bool) -> tuple[str, str]:
    """The client id and secret of one of the two GitHub Apps.

    Signing in uses an app with no permissions, so GitHub's consent screen asks
    for an identity and nothing else. Only a visitor who chooses to add private
    repositories meets the app that can be given them. Where the first is not
    set up, the second does both.
    """
    if not private and settings.GITHUB26_SIGNIN_CLIENT_ID and settings.GITHUB26_SIGNIN_CLIENT_SECRET:
        return settings.GITHUB26_SIGNIN_CLIENT_ID, settings.GITHUB26_SIGNIN_CLIENT_SECRET
    return settings.GITHUB26_CLIENT_ID, settings.GITHUB26_CLIENT_SECRET


def _configured() -> None:
    """Refuse the request with 503 when sign-in has no GitHub App behind it."""
    if not settings.is_github26_configured:
        raise HTTPException(503, "GitHub sign-in is not set up on this server", headers=NO_STORE)


def _is_local(request: Request) -> bool:
    """Whether this is a run on somebody's own machine.

    Read from the address and not from APP_ENV, which the live service does
    not set. Anything that is not plainly local is treated as the live site.
    """
    return request.url.hostname in ("localhost", "127.0.0.1")


def _origin(request: Request) -> str:
    """The site's own origin: the request's on a local run, fixed everywhere else."""
    return str(request.base_url).rstrip("/") if _is_local(request) else CANONICAL


def _current(request: Request) -> gh.Session | None:
    """The session in the sealed cookie, if the request carries a good one."""
    if not settings.is_github26_configured:
        return None
    return gh.unseal(request.cookies.get(COOKIE), settings.GITHUB26_COOKIE_KEY)


def require_session(request: Request) -> gh.Session:
    """Dependency: the signed-in visitor's session, or 503/401."""
    _configured()
    session = _current(request)
    if session is None:
        raise HTTPException(401, "Not signed in to GitHub, or the sign-in is over an hour old", headers=NO_STORE)
    return session


def require_access(session: gh.Session = Depends(require_session)) -> gh.Session:
    """Dependency: a session that can still read GitHub, or 401."""
    if not session.token:
        raise HTTPException(401, "The access to GitHub has been given back. Connect again to read it again", headers=NO_STORE)
    return session


def _same_site(request: Request) -> None:
    """Refuse a state-changing request that another site's page sent."""
    origin = request.headers.get("origin")
    fetch_site = request.headers.get("sec-fetch-site")
    if (origin is not None and origin != _origin(request)) or fetch_site not in (None, "same-origin"):
        raise HTTPException(403, "This request came from another site", headers=NO_STORE)


def _set_cookie(request: Request, response: Response, name: str, value: str, max_age: int) -> None:
    """Set one of the two cookies: httpOnly, this feature's path only, Secure everywhere but a local run."""
    secure = not _is_local(request)
    response.set_cookie(name, value, max_age=max_age, path=COOKIE_PATH, httponly=True,
                        secure=secure, samesite="lax")


def _failed(e: gh.GitHubError) -> JSONResponse:
    """Turn a GitHub failure into the route's answer."""
    response = JSONResponse({"data": None, "errors": [str(e)]}, status_code=e.status, headers=NO_STORE)
    if e.status == 401:
        response.delete_cookie(COOKIE, path=COOKIE_PATH)
    if e.status == 503:
        response.headers["Retry-After"] = "1"
    return response


def _back(request: Request, outcome: str) -> RedirectResponse:
    """Send the visitor back to the page after sign-in, state cookie spent."""
    response = RedirectResponse(f"{_origin(request)}/github26?signin={outcome}", status_code=303, headers=NO_STORE)
    response.delete_cookie(STATE_COOKIE, path=COOKIE_PATH)
    return response


def _state_matches(request: Request, state: str) -> bool:
    """Whether the callback carries the state this browser's sign-in started with."""
    expected = request.cookies.get(STATE_COOKIE) or ""
    return bool(expected) and hmac.compare_digest(expected.encode(), state.encode())


async def _sign_in(request: Request, code: str, started_here: bool, private: bool) -> gh.Session | None:
    """Trade the code for a session, or return None when it must not be used.

    GitHub also lands on the callback after the app is installed on more
    repositories, with a code but no state of ours. Without a state anyone
    could send a visitor a link that signs them in as someone else, so such a
    callback may only renew the session this browser already holds: the code
    must belong to the same GitHub account. A token for any other account is
    cancelled at once.
    """
    current = None if started_here else _current(request)
    if not started_here and (current is None or not request.query_params.get("installation_id")):
        return None
    try:
        token = await gh.exchange_code(code, *_app(private), f"{_origin(request)}/api/github26/callback")
        session = replace(await gh.open_session(token), private=private)
    except gh.GitHubError as e:
        logger.warning("github26 sign-in failed: %s", e)
        return None
    if current is not None and not hmac.compare_digest(current.user_id.encode(), session.user_id.encode()):
        await gh.revoke(token, *_app(private))
        logger.warning("github26 callback without state for a different account: refused")
        return None
    return session


@page_router.api_route("/github26", methods=["GET", "HEAD"])
async def github26_page(request: Request) -> Response:
    """The film page. Its script asks /api/github26/v1/session what to show."""
    return _page(request, None, None)


def _page(request: Request, shared: cards.Shared | None, address: str | None) -> Response:
    """Render the page, opening on the year or on the number a shared link carries."""
    return request.app.state.templates.TemplateResponse(
        request, "pages/github26.html", {"queries": [(title, coloured(query)) for title, query in gh.QUERIES], "shared": shared, "address": address,
                                          "gentle": bool(settings.GITHUB26_SIGNIN_CLIENT_ID)})


def _shared(login: str, code: str) -> cards.Shared:
    """The number a link holds, or 404 when this site did not make that link."""
    shared = cards.unseal(login, code, settings.GITHUB26_LINK_KEY)
    if shared is None:
        raise HTTPException(404, "No such link")
    return shared


@page_router.api_route("/github26/{login}/{code}.jpg", methods=["GET", "HEAD"])
async def github26_card(request: Request, login: str = Path(..., max_length=100),
                        code: str = Path(..., max_length=16)) -> Response:
    """The preview picture of a shared number.

    The address is the whole input, so the answer never changes and may be
    kept by every cache on the way.
    """
    shared = _shared(login, code)
    _limit(request, "card", CARD_LIMIT_PER_MINUTE)
    picture = await run_in_threadpool(cards.render, shared)
    return Response(picture, media_type="image/jpeg", headers={"Cache-Control": "public, max-age=31536000, immutable"})


@page_router.api_route("/github26/{login}/{code}", methods=["GET", "HEAD"])
async def github26_shared(request: Request, login: str = Path(..., max_length=100),
                          code: str = Path(..., max_length=16)) -> Response:
    """The page opened from someone's number."""
    return _page(request, _shared(login, code), f"{login}/{code}")


@page_router.api_route("/{locale}/github26", methods=["GET", "HEAD"])
async def github26_page_localized(request: Request, locale: str = Path(..., max_length=10)) -> Response:
    """The same page under a locale prefix (the film's own text is English)."""
    if locale not in SUPPORTED_LOCALES:
        raise HTTPException(404, f"No locale '{locale}'")
    return await github26_page(request)


@page_router.api_route("/{locale}/github26/{login}/{code}", methods=["GET", "HEAD"])
async def github26_shared_localized(request: Request, locale: str = Path(..., max_length=10),
                                    login: str = Path(..., max_length=100), code: str = Path(..., max_length=16)) -> Response:
    """A shared number under a locale prefix, where the edge may send a visitor."""
    if locale not in SUPPORTED_LOCALES:
        raise HTTPException(404, f"No locale '{locale}'")
    return await github26_shared(request, login, code)


def _start(request: Request, url: str, private: bool, query: dict[str, str]) -> RedirectResponse:
    """Send the visitor to GitHub with a one-time state that also remembers which app they went to."""
    state = (PRIVATE_STATE if private else "") + secrets.token_urlsafe(32)
    response = RedirectResponse(f"{url}?{urlencode({**query, 'state': state})}", status_code=303, headers=NO_STORE)
    _set_cookie(request, response, STATE_COOKIE, state, 600)
    return response


def _choose_repositories(request: Request) -> RedirectResponse:
    """Send the visitor to GitHub's list of their repositories, to pick the ones the film may read."""
    return _start(request, f"https://github.com/apps/{settings.GITHUB26_APP_SLUG}/installations/new", True, {})


@api_router.get("/login")
async def login(request: Request, private: bool = False) -> RedirectResponse:
    """Send the visitor to GitHub to sign in.

    Args:
        request: The request.
        private: Sign in through the app that can read private repositories.
            A visitor who has not chosen any is sent to do that next.
    """
    _configured()
    _limit(request, "login", LOGIN_LIMIT_PER_MINUTE)
    return _start(request, gh.AUTHORIZE_URL, private, {
        "client_id": _app(private)[0] or "", "redirect_uri": f"{_origin(request)}/api/github26/callback"})


@api_router.get("/private")
async def add_private(request: Request) -> RedirectResponse:
    """Send the visitor to GitHub to choose private repositories. GitHub signs them in again on the way back."""
    if not settings.GITHUB26_APP_SLUG:
        raise HTTPException(503, "Private repositories are not set up on this server", headers=NO_STORE)
    _configured()
    _limit(request, "login", LOGIN_LIMIT_PER_MINUTE)
    return _choose_repositories(request)


@api_router.get("/callback")
async def callback(request: Request, code: str = Query("", max_length=200),
                   state: str = Query("", max_length=200)) -> RedirectResponse:
    """Finish sign-in: check the state, trade the code, seal the token."""
    _configured()
    _limit(request, "login", LOGIN_LIMIT_PER_MINUTE)
    matched = _state_matches(request, state)
    # Only the app that takes private repositories is ever installed, so a return without our state is from it.
    private = state.startswith(PRIVATE_STATE) if matched else True
    session = await _sign_in(request, code, matched, private) if code else None
    if session is None:
        return _back(request, "failed")
    replaced = _current(request)
    if replaced is not None and replaced.token and not hmac.compare_digest(replaced.token.encode(), session.token.encode()):
        await gh.revoke(replaced.token, *_app(replaced.private))
    # First time through this app: they are signed in, and have not said which repositories yet.
    first = private and matched and bool(settings.GITHUB26_APP_SLUG) and "installation_id" not in request.query_params
    response = (_choose_repositories(request) if first and not await gh.has_installation(session.token)
                else _back(request, "ok"))
    _set_cookie(request, response, COOKIE, gh.seal(session, settings.GITHUB26_COOKIE_KEY), gh.SESSION_SECONDS)
    return response


@api_router.get("/v1/session", response_model=SessionEnvelope)
async def session_state(request: Request) -> JSONResponse:
    """Say whether sign-in is available and who, if anyone, is signed in."""
    session = _current(request)
    state = SessionState(configured=settings.is_github26_configured, login=session.login if session else None,
                         private=bool(session and session.private), access=bool(session and session.token))
    return JSONResponse(SessionEnvelope(data=state).model_dump(), headers=NO_STORE)


@api_router.get("/v1/profile", response_model=ProfileEnvelope,
                responses={401: {"description": "Not signed in"}, 429: {"description": "Rate limited"},
                           502: {"description": "GitHub failed"}, 503: {"description": "Sign-in not set up"}})
async def profile(request: Request, session: gh.Session = Depends(require_access)) -> JSONResponse:
    """The signed-in visitor's calendar and the repositories to scan."""
    _limit(request, "profile", PROFILE_LIMIT_PER_MINUTE, session.user_id)
    try:
        data = Profile(**await gh.fetch_profile(session))
    except gh.GitHubError as e:
        return _failed(e)
    return JSONResponse(ProfileEnvelope(data=data).model_dump(), headers=NO_STORE)


@api_router.post("/v1/commits", response_model=CommitsEnvelope,
                responses={401: {"description": "Not signed in"}, 403: {"description": "Cross-site request"},
                           422: {"description": "Malformed id or cursor"}, 429: {"description": "Rate limited"},
                           502: {"description": "GitHub failed"}})
async def commits(request: Request, query: CommitsQuery,
                  session: gh.Session = Depends(require_access)) -> JSONResponse:
    """One page of the signed-in visitor's own commits in one repository."""
    _same_site(request)
    _limit(request, "commits", COMMITS_LIMIT_PER_MINUTE, session.user_id)
    if not gh.valid_node_id(query.repo) or (query.cursor is not None and not gh.valid_cursor(query.cursor)):
        raise HTTPException(422, "The repository id or the cursor is not in GitHub's format", headers=NO_STORE)
    try:
        data = CommitPage(**await gh.fetch_commits(session, query.repo, query.since, query.until, query.cursor))
    except gh.GitHubError as e:
        return _failed(e)
    return JSONResponse(CommitsEnvelope(data=data).model_dump(), headers=NO_STORE)


@api_router.post("/v1/links", response_model=LinksEnvelope, responses={401: {"description": "Not signed in"}})
async def links(request: Request, query: LinksQuery, session: gh.Session = Depends(require_session)) -> JSONResponse:
    """Make the signed-in visitor's share links. Nothing is stored: the link is the record."""
    _same_site(request)
    _limit(request, "links", LINKS_LIMIT_PER_MINUTE, session.user_id)
    key = settings.GITHUB26_LINK_KEY
    if not key:
        raise HTTPException(503, "Sharing is not set up here", headers=NO_STORE)
    made = [f"{session.login}/{cards.seal(cards.Shared(session.login, n.number, n.kind), key)}" for n in query.numbers]
    return JSONResponse(LinksEnvelope(data=Links(links=made)).model_dump(), headers=NO_STORE)


@api_router.post("/v1/release", response_model=LogoutEnvelope,
                 responses={401: {"description": "Not signed in"}, 403: {"description": "Cross-site request"}})
async def release(request: Request, session: gh.Session = Depends(require_session)) -> JSONResponse:
    """The year has been read: end the access at GitHub and drop the token.

    The cookie goes on saying who they are, which is all a share link needs.
    When GitHub does not confirm, the token is kept so that signing out can
    try again.
    """
    _same_site(request)
    _limit(request, "release", LINKS_LIMIT_PER_MINUTE, session.user_id)
    ended = not session.token or await gh.end_access(session.token, *_app(session.private))
    response = JSONResponse(LogoutEnvelope(data=LoggedOut(revoked=ended)).model_dump(), headers=NO_STORE)
    if ended:
        _set_cookie(request, response, COOKIE, gh.seal(replace(session, token=""), settings.GITHUB26_COOKIE_KEY), gh.SESSION_SECONDS)
    return response


@api_router.post("/v1/logout", response_model=LogoutEnvelope, responses={403: {"description": "Cross-site request"}})
async def logout(request: Request) -> JSONResponse:
    """End the access at GitHub and clear the cookie."""
    _same_site(request)
    session = _current(request)
    revoked = False
    if session is not None:
        revoked = not session.token or await gh.end_access(session.token, *_app(session.private))
    response = JSONResponse(LogoutEnvelope(data=LoggedOut(revoked=revoked)).model_dump(), headers=NO_STORE)
    response.delete_cookie(COOKIE, path=COOKIE_PATH)
    return response
