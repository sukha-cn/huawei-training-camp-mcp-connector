"""Stage-1 feasibility probe for a user-operated persistent Huawei browser session.

This module deliberately does not expose or persist request headers. It only
reports whether a successful activity query carried the two header names that
the existing connector requires.
"""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

_TARGET_HOST = "hihealthbase-drcn.things.dbankcloud.cn"
_TARGET_PATH = "/healthrunninggroup/v1/activityRecord:query"
_REQUIRED_HEADERS = {"authorization", "x-client-id"}
_CAPTURED_HEADERS = _REQUIRED_HEADERS | {"cookie", "x-version"}


def is_target_request(url: str) -> bool:
    """Return whether a URL is the exact known training activity endpoint."""
    try:
        parsed = urlsplit(url)
        return (
            parsed.scheme == "https"
            and parsed.hostname == _TARGET_HOST
            and parsed.path == _TARGET_PATH
        )
    except (TypeError, ValueError):
        return False


def has_required_header_names(header_names: object) -> bool:
    """Check header names only; callers must never log header values."""
    try:
        names = {str(name).lower() for name in header_names}  # type: ignore[union-attr]
    except TypeError:
        return False
    return _REQUIRED_HEADERS <= names


def extract_auth_headers(headers: dict[str, str]) -> dict[str, str] | None:
    """Copy only connector-supported authentication headers from a request."""
    normalized = {str(key).lower(): str(value) for key, value in headers.items()}
    if not _REQUIRED_HEADERS <= normalized.keys():
        return None
    if not normalized.get("authorization") or not normalized.get("x-client-id"):
        return None
    mapping = {"authorization": "Authorization", "x-client-id": "x-client-id",
               "x-version": "x-version", "cookie": "Cookie"}
    return {mapping[name]: normalized[name] for name in _CAPTURED_HEADERS if normalized.get(name)}


_ROUTE_EXTRA_CHARS = set("/-_.")

def _safe_route(fragment: str) -> str:
    """Return an SPA route fragment such as ``#/dashboard``, or "" if not one.

    Training Camp is hash-routed, so the fragment carries the route that makes
    the page load its training data. Keep a plain path only: any route
    parameters are dropped, and anything that does not look like a path is
    discarded so a ticket or token can never be persisted this way.
    """
    if not fragment or len(fragment) > 200:
        return ""
    path = fragment.split("?", 1)[0].split("&", 1)[0]
    if path in ("", "/") or not path.startswith("/"):
        return ""
    if not all(ch.isascii() and (ch.isalnum() or ch in _ROUTE_EXTRA_CHARS) for ch in path):
        return ""
    return "#" + path


def safe_page_url(url: str) -> str | None:
    """Keep the HTTPS origin/path plus the SPA route; discard query and route data."""
    try:
        parsed = urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            return None
        host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
        port = f":{parsed.port}" if parsed.port else ""
        return f"https://{host}{port}{parsed.path or '/'}{_safe_route(parsed.fragment)}"
    except (TypeError, ValueError):
        return None


def profile_path() -> Path:
    """Return the dedicated, user-local browser profile directory."""
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA")
        if not base:
            raise RuntimeError(
                "LOCALAPPDATA is unavailable; browser recovery needs a user profile directory."
            )
        return Path(base) / "HuaweiTrainingCampMCP" / "browser-profile"
    if sys.platform == "darwin":
        return (
            Path.home() / "Library" / "Application Support"
            / "HuaweiTrainingCampMCP" / "browser-profile"
        )
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "HuaweiTrainingCampMCP" / "browser-profile"


def browser_channel() -> str | None:
    """Return the Playwright channel to drive, or None for the bundled Chromium.

    Windows must use the installed Edge: the bundled Chromium cannot start
    there. macOS prefers an installed Chromium-family browser and falls back to
    the bundled build, which the reader is expected to have run
    `playwright install chromium` for.
    """
    if sys.platform == "win32":
        return "msedge"
    if sys.platform == "darwin":
        if Path("/Applications/Microsoft Edge.app").is_dir():
            return "msedge"
        if Path("/Applications/Google Chrome.app").is_dir():
            return "chrome"
    return None


# 辅助授权：只在专用授权域、且页面不需要任何输入时点一次「登录」。
# 一旦出现密码框 / 一次性验证码输入，整次辅助立即放弃——需要凭据的环节
# 一律留给用户本人，程序不代填、不代收短信、不绕验证码。
_AUTHORIZE_LABELS = ("登录", "Log in", "Sign in")
_AUTHORIZE_FRAME_HOSTS = (
    "oauth-login.cloud.huawei.com",
    "id1.cloud.huawei.com",
    "health.cloud.huawei.com",
)
_CREDENTIAL_INPUT_SELECTORS = (
    "input[type=password]",
    "input[autocomplete=one-time-code]",
    "input[name*=verify i]",
    "input[name*=code i]",
)


def _host_of(frame) -> str:
    try:
        return urlsplit(frame.url).hostname or ""
    except Exception:
        return ""


async def click_authorize_once(context) -> bool:
    """Click the sign-in button once, only when no credential input is present.

    Returns True when a button was clicked. Returns False immediately if any
    frame of the authorisation flow shows a password or verification-code
    input; those cases stay manual on purpose.
    """
    for page in context.pages:
        for frame in page.frames:
            host = _host_of(frame)
            if not any(allowed in host for allowed in _AUTHORIZE_FRAME_HOSTS):
                continue
            try:
                for selector in _CREDENTIAL_INPUT_SELECTORS:
                    if await frame.locator(selector).count():
                        return False
                for label in _AUTHORIZE_LABELS:
                    locator = frame.get_by_role("button", name=label)
                    if await locator.count() and await locator.first.is_visible():
                        await locator.first.click(timeout=3000)
                        return True
            except Exception:
                continue
    return False


async def _assist_authorizing(
    context, result, *, attempts: int = 5, interval: float = 3.0
) -> None:
    """Retry the assisted click a few times while the capture is still pending."""
    for _ in range(attempts):
        if result.done():
            return
        if await click_authorize_once(context):
            return
        await asyncio.sleep(interval)


async def apply_session_state(context, session_state) -> None:
    """Replay captured cookies so the app can re-authenticate without a human.

    The Training Camp app keeps its ticket in session-level cookies, which a
    persistent profile does not survive across launches. Replaying them is what
    makes the next capture need no sign-in. Failures are ignored: a stale state
    just means the page asks the user to sign in again.
    """
    cookies = (session_state or {}).get("cookies")
    if not isinstance(cookies, list) or not cookies:
        return
    try:
        await context.add_cookies(cookies)
    except Exception:
        return


async def capture_from_context(
    context, *, timeout_seconds: float, start_url: str | None = None, assist_authorize: bool = False
):
    """Capture one credential-bearing 200 request without exposing its values.

    ``assist_authorize`` lets the caller click a ready sign-in button when the
    page only needs a confirmation (no password, no verification code).
    """
    page = context.pages[0] if context.pages else await context.new_page()
    loop = asyncio.get_running_loop()
    result = loop.create_future()
    pending: set[asyncio.Task] = set()

    async def inspect_response(response) -> None:
        if result.done() or response.status != 200 or not is_target_request(response.url):
            return
        try:
            request = response.request
            headers = await request.all_headers()
            auth_headers = extract_auth_headers(headers)
            if auth_headers:
                try:
                    page_url = safe_page_url(request.frame.url)
                except Exception:
                    page_url = None
                try:
                    session_state = await context.storage_state()
                except Exception:
                    session_state = None
                result.set_result((auth_headers, page_url, session_state))
        except Exception:
            return

    def on_response(response) -> None:
        if result.done():
            return
        task = asyncio.create_task(inspect_response(response))
        pending.add(task)
        task.add_done_callback(pending.discard)

    context.on("response", on_response)
    assist_task: asyncio.Task | None = None
    if assist_authorize:
        assist_task = asyncio.create_task(_assist_authorizing(context, result))
    if start_url:
        try:
            await page.goto(start_url, wait_until="domcontentloaded")
        except Exception:
            # The request listener remains active; a user may navigate manually.
            pass
    try:
        return await asyncio.wait_for(result, timeout=timeout_seconds)
    finally:
        if assist_task is not None:
            assist_task.cancel()
            await asyncio.gather(assist_task, return_exceptions=True)
        if pending:
            await asyncio.gather(*tuple(pending), return_exceptions=True)
