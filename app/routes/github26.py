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
    GET  /api/github26/v1/year/{name}    anybody's public daily counts, and links to share them; no sign-in
    GET  /api/github26/v1/line           is there room for another sign-in this hour
    POST /api/github26/v1/access         hand the token to the tab that signed in
    POST /api/github26/v1/release        the year is read: end the access, keep who it was for the share links
    POST /api/github26/v1/links          the signed-in visitor's share links
    POST /api/github26/v1/logout         end the access, clear the cookie

No route here reads commits, and none passes a visitor's question on to GitHub:
their browser asks GitHub itself (static/github26/github.js). The sign-in and
data routes sit under /api/ because the locale-redirect worker leaves /api/
alone; a redirect in the middle of sign-in would drop the state. Nothing is
stored: the token lives in the visitor's own cookie (sealed, until their year is
read, an hour at most) and every answer is ``no-store``.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import logging
import os
import secrets
import time
from collections import deque
from dataclasses import replace
from typing import Literal
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field

from app import github26 as gh
from app import github26_card as cards
from app import github26_public as public
from app.github26_show import coloured
from app.config import settings
from app.i18n.config import SUPPORTED_LOCALES
from app.security.logging import unnamed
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
        elif isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str) and "/github26/" in args[2]:
            record.args = (*args[:2], unnamed(args[2]), *args[3:])
        return True


logging.getLogger("uvicorn.access").addFilter(_NoQueryInAccessLog())

page_router = APIRouter()
api_router = APIRouter(prefix="/api/github26")

COOKIE = "gh26"
STATE_COOKIE = "gh26_state"
COOKIE_PATH = "/api/github26"
CANONICAL = "https://blakecrosley.com"
INSTALL_URL = "https://github.com/apps/{slug}/installations/new"
PRIVATE_STATE = "p."             # how a sign-in state says it went to the app for private repositories
INSTALL_STATE = "i."             # ... and that it went on to GitHub's page for picking them
# What the page may do: run its own modules, and talk to this site and to GitHub. Nothing else.
POLICY = ("default-src 'none'; script-src 'self' {importmap}; worker-src 'self'; connect-src 'self' https://api.github.com; style-src 'self'; font-src 'self'; "
          "img-src 'self' data: blob:; media-src 'self' blob:; form-action 'self'; base-uri 'none'")
NO_STORE = {"Cache-Control": "no-store, no-cache, private"}

# A person never reaches these limits; a script does.
_limiter = InMemoryRateLimiter()
LOGIN_LIMIT_PER_MINUTE = 60     # an office can share one address
ACCESS_LIMIT_PER_MINUTE = 10
LINE_LIMIT_PER_MINUTE = 20
NAMES_LIMIT_PER_MINUTE = 30      # names one address may look up
LINKS_LIMIT_PER_MINUTE = 30
# GitHub gives an app 2,000 tokens an hour and refuses everybody once they are gone. A few are kept back
# for people who are already on GitHub's side when the hour fills.
SIGN_INS_PER_HOUR = 1900
# An address that keeps bringing codes GitHub refuses is using up everybody's tokens.
REFUSED_CODES_PER_HOUR = 10
_refused: dict[str, deque[float]] = {}
# The site's accesses that are not yet over: the token, whose app it is from, and the task that will end it.
LEASE_SECONDS = 1200             # a reading takes a minute or two; nobody needs the access for longer than this
RETRY_AFTER = (5, 30, 120, 600)  # when GitHub does not confirm that an access is over, ask again after so many seconds
_leases: dict[str, "_Lease"] = {}
# When each app's tokens of the last hour were asked for. The site is one process, so this is all of them.
_sign_ins: dict[bool, deque[float]] = {False: deque(), True: deque()}
_refused_until: dict[bool, float] = {False: 0, True: 0}       # GitHub itself said the app has none left
MOST_DRAWINGS = 200              # preview pictures waiting to be drawn
CARD_LIMIT_PER_MINUTE = 600         # preview pictures one address may ask to have drawn; a network asks for every link posted on it


class SessionState(BaseModel):
    """Whether sign-in works here and who is signed in."""

    configured: bool
    login: str | None
    private: bool
    names: bool = Field(description="Whether anybody's public year can be looked up by name here")
    access: bool = Field(description="Whether the site can still read this visitor's GitHub; false once it has given its access back")


class Access(BaseModel):
    """What the visitor's browser needs to ask GitHub itself."""

    token: str
    user: str = Field(description="Their GraphQL node id, which picks out their own commits")
    login: str


class AccessQuery(BaseModel):
    """What the tab that signed in was given to show for it."""

    proof: str = Field(min_length=20, max_length=100)


class Line(BaseModel):
    """Whether another sign-in fits in this hour."""

    open: bool
    seconds: int = Field(description="How long until the next place, when there is none now")


class PublicYear(BaseModel):
    """What a stranger can see of somebody's year."""

    login: str
    calendar: list[tuple[str, int, int]]
    before: int
    today: str
    links: dict[str, tuple[int, str]] = Field(description="Each number their last card can carry, by kind, and its address under /github26/")


class LoggedOut(BaseModel):
    """Whether GitHub confirmed the access is over."""

    revoked: bool


class Number(BaseModel):
    """One number a visitor may want to share."""

    kind: Literal["days", "commits", "in-a-day", "active-days", "contributions", "contributions-in-a-day"]
    number: int = Field(ge=1, le=cards.MOST)


class LinksQuery(BaseModel):
    """The numbers on the visitor's last card."""

    login: str = Field(max_length=100, description="Whose film the numbers are from; it must be who is signed in")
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


class AccessEnvelope(BaseModel):
    data: Access
    errors: list[str] = []


class LineEnvelope(BaseModel):
    data: Line
    errors: list[str] = []


class PublicYearEnvelope(BaseModel):
    data: PublicYear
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


def _has_public_app() -> bool:
    """Whether the app with no permissions is set up, both halves of it. The page's offer and the sign-in ask this same question."""
    return bool(settings.GITHUB26_SIGNIN_CLIENT_ID and settings.GITHUB26_SIGNIN_CLIENT_SECRET)


def _app(private: bool) -> tuple[str, str]:
    """The client id and secret of one of the two GitHub Apps.

    "Public information only" uses an app with no permissions, so GitHub's
    consent screen asks for an identity and nothing else. Where that app is not
    set up the page does not offer it and login refuses it.
    """
    if not private:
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
    return request.url.hostname in ("localhost", "127.0.0.1") and not os.getenv("RAILWAY_ENVIRONMENT")


def _origin(request: Request) -> str:
    """The site's own origin: the request's on a local run, fixed everywhere else."""
    return str(request.base_url).rstrip("/") if _is_local(request) else CANONICAL


def _held(request: Request) -> gh.Session | None:
    """The session in the sealed cookie, if the request carries a good one, finished or not."""
    if not settings.is_github26_configured:
        return None
    return gh.unseal(request.cookies.get(COOKIE), settings.GITHUB26_COOKIE_KEY)


def _current(request: Request) -> gh.Session | None:
    """The visitor's session, if they are signed in."""
    session = _held(request)
    return None if session is None or session.pending else session


def require_session(request: Request) -> gh.Session:
    """Dependency: the signed-in visitor's session, or 503/401."""
    _configured()
    session = _current(request)
    if session is None:
        raise HTTPException(401, "Not signed in to GitHub, or the sign-in is over an hour old", headers=NO_STORE)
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


def _back(request: Request, outcome: str, proof: str = "") -> RedirectResponse:
    """Send the visitor back to the page after sign-in, state cookie spent.

    The proof goes in the address's fragment, which browsers keep to
    themselves: it is in no log, no Referer and no request.
    """
    response = RedirectResponse(f"{_origin(request)}/github26?signin={outcome}{f'#k={proof}' if proof else ''}", status_code=303, headers=NO_STORE)
    response.delete_cookie(_state_cookie(request.query_params.get("state", "")), path=COOKIE_PATH)
    return response


def _state_cookie(state: str) -> str:
    """The name of the cookie that keeps a sign-in's state. Each has its own, so two tabs can sign in at once."""
    return f"{STATE_COOKIE}_{_digest(state)[:8]}"


def _until_a_place(private: bool) -> int:
    """Seconds until the app may ask GitHub for another token; 0 when it may now."""
    asked, now = _sign_ins[private], time.monotonic()
    if _refused_until[private] > now:
        return int(_refused_until[private] - now) + 1
    while asked and now - asked[0] >= 3600:
        asked.popleft()
    return 0 if len(asked) < SIGN_INS_PER_HOUR else int(asked[len(asked) - SIGN_INS_PER_HOUR] + 3600 - now) + 1


def _refusals(who: str) -> int:
    """How many codes from this address GitHub has refused in the last hour."""
    now = time.monotonic()
    for address in [a for a, times in _refused.items() if now - times[-1] >= 3600]:
        del _refused[address]
    return sum(now - t < 3600 for t in _refused.get(who, ()))


def _verifier(state: str) -> str:
    """The PKCE code verifier that belongs to a sign-in's state. Only this server can work it out."""
    made = hmac.new(settings.GITHUB26_COOKIE_KEY.encode(), b"pkce:" + state.encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(made).rstrip(b"=").decode()


def _state_matches(request: Request, state: str) -> bool:
    """Whether the callback carries the state this browser's sign-in started with."""
    expected = request.cookies.get(_state_cookie(state)) or ""
    return bool(expected) and hmac.compare_digest(expected.encode(), state.encode())


class _Lease:
    """An access the site still holds, and the task that will end it.

    Attributes:
        token: The token.
        private: Which app gave it.
        ask: What ends it: github26.end_access for a visit that is over,
            github26.revoke for a token a newer sign-in has replaced.
        task: Waits, and then ends it.
    """

    def __init__(self, token: str, private: bool, ask: str, waits: tuple[float, ...]) -> None:
        self.token, self.private, self.ask = token, private, ask
        self.task = asyncio.create_task(self._insist(waits))
        _leases[token] = self

    async def _insist(self, waits: tuple[float, ...]) -> None:
        """Ask GitHub to end it after each wait, until it confirms."""
        for seconds in waits:
            await asyncio.sleep(seconds)
            if await self.confirmed():
                break
        else:
            logger.warning("github26: GitHub never confirmed that an access is over; the token expires by itself")
        if _leases.get(self.token) is self:
            del _leases[self.token]

    async def confirmed(self) -> bool:
        """Ask GitHub once."""
        return await getattr(gh, self.ask)(self.token, *_app(self.private))


def _digest(text: str) -> str:
    """A short name for something that must not be written down itself."""
    return hashlib.sha256(text.encode()).hexdigest()[:24]


async def _end(token: str, private: bool, ask: str = "end_access") -> bool:
    """End an access now. When GitHub does not confirm, go on asking in the background."""
    held = _leases.pop(token, None)
    if held is not None:
        held.task.cancel()
    if await getattr(gh, ask)(token, *_app(private)):
        return True
    _Lease(token, private, ask, RETRY_AFTER)
    return False


async def end_every_access() -> None:
    """The server is stopping: end what it holds now, because nobody will remember to later."""
    held = list(_leases.values())
    if held:
        logger.warning("github26: stopping; ending %d accesses", len(held))
        for lease in held:
            lease.task.cancel()
        await asyncio.wait([asyncio.create_task(lease.confirmed()) for lease in held], timeout=8)
        _leases.clear()


def _live(session: gh.Session) -> bool:
    """Whether the site's access is still on: it was not given back, and its time is not up."""
    return bool(session.token) and time.time() - session.at < LEASE_SECONDS


async def _sign_in(request: Request, code: str, state: str, private: bool) -> gh.Session | None:
    """Trade the code for a session, or return None when it must not be used.

    Args:
        request: The callback's request.
        code: GitHub's one-time code.
        state: The state this browser's sign-in started with, or "" when the
            callback carries none of ours. GitHub also lands here after the app
            is given more repositories, with a code but no state. Without one
            anyone could send a visitor a link that signs them in as someone
            else, so such a callback may only renew the session this browser
            already holds: the code must belong to the same GitHub account. A
            token for any other account is cancelled at once.
        private: Which app the code is from.
    """
    current = None if state else _current(request)
    if not state and (current is None or not request.query_params.get("installation_id")):
        return None
    verifier = _verifier(state) if state and not state.startswith(INSTALL_STATE) else None
    who = get_client_ip(request)
    if _refusals(who) >= REFUSED_CODES_PER_HOUR:
        return None
    _sign_ins[private].append(time.monotonic())
    try:
        token = await gh.exchange_code(code, *_app(private), f"{_origin(request)}/api/github26/callback", verifier)
    except gh.GitHubError as e:
        if e.status == 400:
            _refused.setdefault(who, deque(maxlen=REFUSED_CODES_PER_HOUR)).append(time.monotonic())
        elif e.status == 429:                  # the count here began again with the server, and GitHub's did not
            _refused_until[private] = time.monotonic() + 300
        logger.warning("github26 sign-in failed: %s", e)
        return None
    try:
        session = replace(await gh.open_session(token, secrets.token_urlsafe(24)), private=private)
    except gh.GitHubError as e:
        await _end(token, private)
        logger.warning("github26 sign-in failed: %s", e)
        return None
    if current is not None and not hmac.compare_digest(current.user_id.encode(), session.user_id.encode()):
        await _end(token, private, "revoke")
        logger.warning("github26 callback without state for a different account: refused")
        return None
    return session


@page_router.api_route("/github26", methods=["GET", "HEAD"])
async def github26_page(request: Request) -> Response:
    """The film page. Its script asks /api/github26/v1/session what to show."""
    return _page(request, None, None)


def _page(request: Request, shared: cards.Shared | None, address: str | None) -> Response:
    """Render the page, opening on the year or on the number a shared link carries.

    Its content policy is stricter than the site's. It is sent as a header, and
    written in the page as well, because the edge puts the site's own in the
    header's place; a browser holds the page to both.
    """
    policy: list[str] = []

    def allow(importmap: str) -> str:
        policy.append(POLICY.format(importmap=_csp_hash(importmap)))
        return policy[0]

    response = request.app.state.templates.TemplateResponse(
        request, "pages/github26.html", {"queries": [(title, coloured(query)) for title, query in gh.QUERIES],
                                          "asked": dict(zip(("viewer", "calendar", "repos", "history"), (query for _, query in gh.QUERIES))),
                                          "policy": allow, "shared": shared, "address": address, "gentle": _has_public_app()})
    response.headers["Content-Security-Policy"] = policy[0] + "; frame-ancestors 'none'"
    return response


def _csp_hash(script: str) -> str:
    """The content-security-policy name of an inline script, so that it may run and no other may."""
    return f"'sha256-{base64.b64encode(hashlib.sha256(str(script).encode()).digest()).decode()}'"


def _shared(login: str, code: str) -> cards.Shared:
    """The number a link holds, or 404 when this site did not make that link."""
    shared = cards.unseal(login, code, settings.GITHUB26_LINK_KEY)
    if shared is None:
        raise HTTPException(404, "No such link")
    return shared


_drawing: dict[cards.Shared, asyncio.Task] = {}


async def _drawn(shared: cards.Shared) -> bytes:
    """A preview picture. People who ask for the same one at the same time share the drawing of it, and two are drawn at once."""
    task = _drawing.get(shared)
    if task is None:
        if len(_drawing) >= MOST_DRAWINGS:
            raise HTTPException(503, "Too many pictures are being drawn; try again in a moment", headers={"Retry-After": "5", **NO_STORE})

        async def draw() -> bytes:
            try:
                async with _easels():
                    return await run_in_threadpool(cards.render, shared)
            finally:
                _drawing.pop(shared, None)

        task = _drawing[shared] = asyncio.create_task(draw())
    return await asyncio.shield(task)


def _easels(made: dict = {}) -> asyncio.Semaphore:  # noqa: B006  (one for each event loop, kept between calls)
    loop = asyncio.get_running_loop()
    if made.get("loop") is not loop:
        made.update(loop=loop, easels=asyncio.Semaphore(2))
    return made["easels"]


@page_router.api_route("/github26/{login}/{code}.jpg", methods=["GET", "HEAD"])
async def github26_card(request: Request, login: str = Path(..., max_length=100),
                        code: str = Path(..., max_length=16)) -> Response:
    """The preview picture of a shared number.

    The address is the whole input, so the answer never changes and may be
    kept by every cache on the way.
    """
    shared = _shared(login, code)
    _limit(request, "card", CARD_LIMIT_PER_MINUTE)
    picture = b"" if request.method == "HEAD" else await _drawn(shared)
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


def _start(request: Request, url: str, state: str, query: dict[str, str]) -> RedirectResponse:
    """Send the visitor to GitHub with a one-time state, kept in a cookie to compare on the way back."""
    response = RedirectResponse(f"{url}?{urlencode({**query, 'state': state})}", status_code=303, headers=NO_STORE)
    _set_cookie(request, response, _state_cookie(state), state, 900)
    return response


def _choose_repositories(request: Request) -> RedirectResponse:
    """Send the visitor to GitHub's page for picking the repositories the film may read. It signs them in as well."""
    return _start(request, INSTALL_URL.format(slug=settings.GITHUB26_APP_SLUG), INSTALL_STATE + secrets.token_urlsafe(32), {})


@api_router.get("/login")
async def login(request: Request, private: bool = False) -> RedirectResponse:
    """Send the visitor to GitHub to sign in.

    Everybody signs in first, whether or not they have picked repositories
    before. GitHub's page for picking them is no place to start: to someone who
    already has the app it is a settings page, with nothing to save and no way
    back here. The callback sends on to it only those who have picked none.

    Args:
        request: The request.
        private: Sign in through the app that can read private repositories.
    """
    _configured()
    _limit(request, "login", LOGIN_LIMIT_PER_MINUTE)
    if not private and not _has_public_app():
        return _back(request, "failed")        # never the app that asks for more than they chose
    if _until_a_place(private):
        return _back(request, "full" if private else "full-public")
    state = (PRIVATE_STATE if private else "") + secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(_verifier(state).encode()).digest()).rstrip(b"=").decode()
    return _start(request, gh.AUTHORIZE_URL, state, {
        "client_id": _app(private)[0] or "", "redirect_uri": f"{_origin(request)}/api/github26/callback",
        "code_challenge": challenge, "code_challenge_method": "S256"})


@api_router.get("/private")
async def add_private(request: Request) -> RedirectResponse:
    """Send the visitor to GitHub to change which repositories the film may read.

    To someone who has the app, GitHub shows a settings page and does not send
    them back, so the page opens this in a tab of its own.
    """
    if not settings.GITHUB26_APP_SLUG:
        raise HTTPException(503, "Private repositories are not set up on this server", headers=NO_STORE)
    _configured()
    _limit(request, "login", LOGIN_LIMIT_PER_MINUTE)
    if _until_a_place(True):
        return _back(request, "full")
    return _choose_repositories(request)


@api_router.get("/callback")
async def callback(request: Request, code: str = Query("", max_length=200), state: str = Query("", max_length=200),
                   error: str = Query("", max_length=100), setup_action: str = Query("", max_length=40)) -> RedirectResponse:
    """Finish sign-in: check the state, trade the code, seal the token."""
    _configured()
    _limit(request, "login", LOGIN_LIMIT_PER_MINUTE)
    matched = _state_matches(request, state)
    # Only the app that takes private repositories is ever installed, so a return without our state is from it.
    private = state.startswith((PRIVATE_STATE, INSTALL_STATE)) if matched else True
    held = _held(request)
    waiting = held if held is not None and held.pending and _live(held) and (matched and state.startswith(INSTALL_STATE) or not state) else None
    if waiting is not None:
        # Back from picking repositories. The token they signed in with can read them now; GitHub's new code is not
        # needed, and using it would spend another of the hour's tokens.
        if setup_action == "request" or "installation_id" in request.query_params and await gh.has_installation(waiting.token):
            return _signed_in(request, replace(waiting, pending=False), "requested" if setup_action == "request" else "ok")
        if not code:
            await _end(waiting.token, waiting.private)
            response = _back(request, "declined")
            response.delete_cookie(COOKIE, path=COOKIE_PATH)
            return response
    if not code:
        return _back(request, "declined" if error == "access_denied" else "requested" if setup_action == "request" else "failed")
    if state and not matched:
        return _back(request, "failed")         # a state, and not ours: somebody else's sign-in, or one long over
    session = await _sign_in(request, code, state, private)
    if session is None:
        return _back(request, "full" if _until_a_place(private) else "failed")
    if held is not None and held.token and not hmac.compare_digest(held.token.encode(), session.token.encode()):
        await _end(held.token, held.private, "revoke")
    _Lease(session.token, private, "end_access", (LEASE_SECONDS, *RETRY_AFTER))       # whatever happens, it ends: a visitor may close the tab
    if private and settings.GITHUB26_APP_SLUG and "installation_id" not in request.query_params and not await gh.has_installation(session.token):
        # Their first time. They pick repositories now, and until they have, they are not signed in: someone who turns
        # back there has shared nothing.
        response = _choose_repositories(request)
        _set_cookie(request, response, COOKIE, gh.seal(replace(session, pending=True), settings.GITHUB26_COOKIE_KEY), gh.SESSION_SECONDS)
        return response
    return _signed_in(request, session, "requested" if setup_action == "request" else "ok")


def _signed_in(request: Request, session: gh.Session, outcome: str) -> RedirectResponse:
    """Back to the page with the session sealed and the tab's proof in the address."""
    response = _back(request, outcome, session.proof)
    _set_cookie(request, response, COOKIE, gh.seal(session, settings.GITHUB26_COOKIE_KEY, now=session.at or None), gh.SESSION_SECONDS)
    return response


@api_router.get("/v1/session", response_model=SessionEnvelope)
async def session_state(request: Request) -> JSONResponse:
    """Say whether sign-in is available and who, if anyone, is signed in."""
    session = _current(request)
    state = SessionState(configured=settings.is_github26_configured, login=session.login if session else None,
                         private=bool(session and session.private), access=bool(session and _live(session)),
                         names=bool(settings.GITHUB26_PUBLIC_TOKEN))
    return JSONResponse(SessionEnvelope(data=state).model_dump(), headers=NO_STORE)


@api_router.get("/v1/year/{name}", response_model=PublicYearEnvelope,
                responses={404: {"description": "Nobody has that name"}, 503: {"description": "GitHub cannot be asked now"}})
async def public_year(request: Request, name: str = Path(..., max_length=39)) -> JSONResponse:
    """Anybody's public daily counts. The links are made here from GitHub's own answer, so their numbers are GitHub's."""
    if not settings.GITHUB26_PUBLIC_TOKEN:
        raise HTTPException(503, "Names cannot be looked up on this server", headers=NO_STORE)
    _limit(request, "names", NAMES_LIMIT_PER_MINUTE)
    try:
        year = await public.year_of(name, settings.GITHUB26_PUBLIC_TOKEN) if public.NAME.fullmatch(name) else None
    except public.Busy as e:
        minutes = -(-e.seconds // 60)
        raise HTTPException(503, f"GitHub is answering a lot of people. Try again in {'a minute' if minutes < 2 else f'{minutes} minutes'}, or connect your own account.",
                            headers={"Retry-After": str(e.seconds), **NO_STORE}) from e
    if year is None:
        # Not raised: the site answers a raised 404 with its own "not found" page.
        return JSONResponse({"data": None, "errors": ["Nobody on GitHub has that name."]}, status_code=404, headers=NO_STORE)
    key = settings.GITHUB26_LINK_KEY
    links = {kind: (n, f"{year.login}/{cards.seal(cards.Shared(year.login, n, kind), key)}") for kind, n in year.numbers().items()} if key else {}
    return JSONResponse(PublicYearEnvelope(data=PublicYear(login=year.login, calendar=year.calendar, before=year.before, today=year.today, links=links)).model_dump(),
                        headers={"Cache-Control": "private, max-age=600"})


@api_router.get("/v1/line", response_model=LineEnvelope)
async def line(request: Request, private: bool = True) -> JSONResponse:
    """Say whether GitHub has room for another sign-in, for a page that is waiting for one."""
    _limit(request, "line", LINE_LIMIT_PER_MINUTE)
    seconds = _until_a_place(private)
    return JSONResponse(LineEnvelope(data=Line(open=not seconds, seconds=seconds)).model_dump(), headers=NO_STORE)


@api_router.post("/v1/access", response_model=AccessEnvelope,
                 responses={401: {"description": "Not signed in, or the access was given back"}, 403: {"description": "Not the tab that signed in"}})
async def access(request: Request, query: AccessQuery, session: gh.Session = Depends(require_session)) -> JSONResponse:
    """Hand the token to the tab that signed in, so that it can ask GitHub itself.

    The cookie alone is not enough. The tab also shows the proof it was given
    in its address, so a script on another page of this site gets nothing.
    """
    _same_site(request)
    _limit(request, "access", ACCESS_LIMIT_PER_MINUTE, session.user_id)
    if not _live(session):
        raise HTTPException(401, "The access to GitHub has been given back. Connect again to read it again", headers=NO_STORE)
    if not session.proof or not hmac.compare_digest(session.proof.encode(), query.proof.encode()):
        raise HTTPException(403, "This is not the tab that signed in", headers=NO_STORE)
    return JSONResponse(AccessEnvelope(data=Access(token=session.token, user=session.user_id, login=session.login)).model_dump(), headers=NO_STORE)


@api_router.post("/v1/links", response_model=LinksEnvelope, responses={401: {"description": "Not signed in"}})
async def links(request: Request, query: LinksQuery, session: gh.Session = Depends(require_session)) -> JSONResponse:
    """Make the signed-in visitor's share links. Nothing is stored: the link is the record.

    The numbers are worked out in the visitor's browser and are taken at their
    word, as long as a year could hold them.
    """
    _same_site(request)
    if query.login.lower() != session.login.lower():
        raise HTTPException(403, "Somebody else has signed in since", headers=NO_STORE)
    if any(n.number > cards.LARGEST.get(n.kind, cards.MOST) for n in query.numbers):
        raise HTTPException(422, "No year has that many days", headers=NO_STORE)
    _limit(request, "links", LINKS_LIMIT_PER_MINUTE, session.user_id)
    key = settings.GITHUB26_LINK_KEY
    if not key:
        raise HTTPException(503, "Sharing is not set up here", headers=NO_STORE)
    made = [f"{session.login}/{cards.seal(cards.Shared(session.login, n.number, n.kind), key)}" for n in query.numbers]
    return JSONResponse(LinksEnvelope(data=Links(links=made)).model_dump(), headers=NO_STORE)


@api_router.post("/v1/release", response_model=LogoutEnvelope,
                 responses={401: {"description": "Not signed in"}, 403: {"description": "Cross-site request, or another sign-in has taken over"}})
async def release(request: Request, query: AccessQuery, session: gh.Session = Depends(require_session)) -> JSONResponse:
    """The year has been read: end the access at GitHub and drop the token.

    The cookie goes on saying who they are, until the hour it began with is
    over, which is all a share link needs. When GitHub does not confirm, the
    server goes on asking; the token is gone from the cookie either way.
    """
    _same_site(request)
    _limit(request, "release", LINKS_LIMIT_PER_MINUTE, session.user_id)
    if not hmac.compare_digest(session.proof.encode(), query.proof.encode()):
        raise HTTPException(403, "Another tab has signed in since", headers=NO_STORE)
    ended = not session.token or await _end(session.token, session.private)
    response = JSONResponse(LogoutEnvelope(data=LoggedOut(revoked=ended)).model_dump(), headers=NO_STORE)
    _set_cookie(request, response, COOKIE, gh.seal(replace(session, token="", left=session.left if ended else _digest(session.token)), settings.GITHUB26_COOKIE_KEY, now=session.at),
                max(1, int(session.at + gh.SESSION_SECONDS - time.time())))
    return response


@api_router.post("/v1/logout", response_model=LogoutEnvelope, responses={403: {"description": "Cross-site request"}})
async def logout(request: Request) -> JSONResponse:
    """End the access at GitHub and clear the cookie. When GitHub does not confirm, the server goes on asking."""
    _same_site(request)
    session = _held(request)
    revoked = False
    if session is not None:
        if session.token:
            revoked = await _end(session.token, session.private)
        else:               # given back already; if GitHub had not confirmed it then, has it since?
            revoked = session.left not in map(_digest, _leases)
    response = JSONResponse(LogoutEnvelope(data=LoggedOut(revoked=revoked)).model_dump(), headers=NO_STORE)
    response.delete_cookie(COOKIE, path=COOKIE_PATH)
    return response
