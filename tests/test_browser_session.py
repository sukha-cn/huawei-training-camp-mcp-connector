import asyncio

from src.huawei_health_mcp.auth.browser_session import (
    apply_session_state,
    click_authorize_once,
    extract_auth_headers,
    has_required_header_names,
    is_target_request,
    safe_page_url,
)


def test_accepts_only_exact_https_activity_endpoint():
    assert is_target_request(
        "https://hihealthbase-drcn.things.dbankcloud.cn/healthrunninggroup/v1/activityRecord:query"
    )
    assert not is_target_request(
        "http://hihealthbase-drcn.things.dbankcloud.cn/healthrunninggroup/v1/activityRecord:query"
    )
    assert not is_target_request(
        "https://example.test/healthrunninggroup/v1/activityRecord:query"
    )
    assert not is_target_request(
        "https://hihealthbase-drcn.things.dbankcloud.cn/healthrunninggroup/v1/healthRecords"
    )


def test_checks_header_names_without_needing_values():
    assert has_required_header_names(["Authorization", "x-client-id"])
    assert not has_required_header_names(["Authorization"])
    assert not has_required_header_names(None)


def test_extracts_only_supported_auth_headers():
    headers = extract_auth_headers({
        "Authorization": "Bearer synthetic",
        "X-Client-Id": "synthetic-client",
        "x-version": "synthetic-version",
        "Cookie": "synthetic-cookie",
        "x-unrelated-secret": "must-not-be-copied",
    })
    assert headers == {
        "Authorization": "Bearer synthetic",
        "x-client-id": "synthetic-client",
        "x-version": "synthetic-version",
        "Cookie": "synthetic-cookie",
    }


def test_page_url_discards_query_and_fragment():
    assert safe_page_url("https://camp.example/path?ticket=private#section") == (
        "https://camp.example/path"
    )
    assert safe_page_url("http://camp.example/path") is None
    assert safe_page_url("https://user:pass@camp.example/path") is None


def test_page_url_keeps_spa_route():
    """Training Camp 是 hash 路由：丢了 fragment 就回不到训练记录页。"""
    route = "https://health.cloud.huawei.com/TrainingCamp"
    assert safe_page_url(f"{route}#/dashboard") == f"{route}#/dashboard"
    assert safe_page_url(f"{route}#/dashboard?a=1&b=2") == f"{route}#/dashboard"
    assert safe_page_url(f"{route}#/dashboard/") == f"{route}#/dashboard/"


def test_page_url_rejects_non_route_fragments():
    """不是路径的 fragment（锚点、带 token 的查询串）一律丢弃。"""
    route = "https://health.cloud.huawei.com/TrainingCamp"
    assert safe_page_url(f"{route}#section") == route
    assert safe_page_url(f"{route}#access_token=leaked") == route
    assert safe_page_url(f"{route}#/a b") == route
    assert safe_page_url(f"{route}#/") == route
    assert safe_page_url(f"{route}#") == route


class _FakeContext:
    def __init__(self, fail: bool = False):
        self.fail = fail
        self.injected = None

    async def add_cookies(self, cookies):
        if self.fail:
            raise RuntimeError("cannot add")
        self.injected = cookies


def test_session_state_is_replayed_as_cookies():
    ctx = _FakeContext()
    state = {"cookies": [{"name": "sid", "value": "x", "domain": ".example"}], "origins": []}
    asyncio.run(apply_session_state(ctx, state))
    assert ctx.injected == state["cookies"]


def test_missing_or_broken_session_state_is_ignored():
    for state in (None, {}, {"cookies": []}, {"cookies": "not-a-list"}):
        ctx = _FakeContext()
        asyncio.run(apply_session_state(ctx, state))
        assert ctx.injected is None

    # A stale state must not break the capture flow.
    ctx = _FakeContext(fail=True)
    asyncio.run(apply_session_state(ctx, {"cookies": [{"name": "sid"}]}))


class _StubLocator:
    def __init__(self, count: int = 0, clicks: list | None = None):
        self._count = count
        self._clicks = clicks

    async def count(self):
        return self._count

    @property
    def first(self):
        return self

    async def is_visible(self):
        return True

    async def click(self, timeout=None):
        if self._clicks is not None:
            self._clicks.append("clicked")


class _StubFrame:
    def __init__(self, url, *, has_input=False, has_button=True, clicks=None):
        self.url = url
        self._has_input = has_input
        self._has_button = has_button
        self._clicks = clicks if clicks is not None else []

    def locator(self, selector):
        return _StubLocator(1 if self._has_input else 0)

    def get_by_role(self, role, name=None):
        return _StubLocator(1 if self._has_button else 0, self._clicks)


class _StubContext:
    def __init__(self, frames):
        self.pages = [type("Page", (), {"frames": frames})()]


_AUTH_FRAME = "https://oauth-login.cloud.huawei.com/oauth2/v3/authorize?client_id=x"


def test_assisted_authorize_clicks_when_no_input_is_needed():
    frame = _StubFrame(_AUTH_FRAME)
    ctx = _StubContext([frame])
    assert asyncio.run(click_authorize_once(ctx)) is True
    assert frame._clicks == ["clicked"]


def test_assisted_authorize_never_clicks_when_credentials_are_required():
    """出现任何凭据输入就放弃：密码、一次性验证码一律交给用户本人。"""
    frame = _StubFrame(_AUTH_FRAME, has_input=True)
    ctx = _StubContext([frame])
    assert asyncio.run(click_authorize_once(ctx)) is False
    assert frame._clicks == []


def test_assisted_authorize_ignores_unrelated_pages():
    frame = _StubFrame("https://example.test/login", has_button=True)
    ctx = _StubContext([frame])
    assert asyncio.run(click_authorize_once(ctx)) is False
    assert frame._clicks == []


def test_assisted_authorize_returns_false_without_a_button():
    frame = _StubFrame(_AUTH_FRAME, has_button=False)
    ctx = _StubContext([frame])
    assert asyncio.run(click_authorize_once(ctx)) is False
