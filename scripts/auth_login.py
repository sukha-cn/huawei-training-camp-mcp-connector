"""Capture a normal successful Training Camp request into local encrypted storage.

The user operates the dedicated browser profile manually. Credential values are
never printed; only the allowlisted headers from a successful activity request
are encrypted (Windows DPAPI / macOS Keychain) and saved locally.
"""

from __future__ import annotations

import argparse
import asyncio
import re

from playwright.async_api import async_playwright

from src.huawei_health_mcp.auth.browser_session import (
    browser_channel,
    capture_from_context,
    profile_path,
)
from src.huawei_health_mcp.auth.credential_store import (
    CredentialStore,
    CredentialStoreError,
    StoredCredentials,
)

_PHASE = "initialization"

# 直接打开应用入口，省掉手工找页面的步骤。
TRAINING_CAMP_URL = "https://health.cloud.huawei.com/TrainingCamp"


async def run(round_number: int) -> int:
    global _PHASE
    _PHASE = "prepare profile"
    profile = profile_path()
    profile.mkdir(parents=True, exist_ok=True)
    captured = None

    async with async_playwright() as playwright:
        _PHASE = "launch dedicated browser profile"
        context = await playwright.chromium.launch_persistent_context(
            user_data_dir=str(profile),
            headless=False,
            # On Windows the bundled Chromium cannot start because its
            # side-by-side runtime is unavailable, so the installed Edge is
            # driven instead. On macOS an installed Edge/Chrome is preferred.
            # Either way this dedicated data directory is used, never the
            # user's normal browser profile.
            channel=browser_channel(),
        )
        page = context.pages[0] if context.pages else await context.new_page()

        _PHASE = "open the Training Camp page"
        try:
            await page.goto(TRAINING_CAMP_URL, wait_until="domcontentloaded")
        except Exception:
            # The capture listener stays active; the user can navigate manually.
            pass

        _PHASE = "wait for the user to sign in"
        print(f"第 {round_number} 轮：窗口已打开 Training Camp 页面。")
        print("若显示登录，请在该窗口里完成登录（扫码），然后点进「训练记录」让数据加载。")
        capture_task = asyncio.create_task(
            capture_from_context(context, timeout_seconds=180)
        )
        print("数据加载完成后回到此窗口按 Enter；成功时凭证会加密保存到本地凭证存储，不会显示。")
        await asyncio.to_thread(input)
        done, _ = await asyncio.wait({capture_task}, timeout=3)
        if done:
            captured = capture_task.result()
        else:
            capture_task.cancel()
            await asyncio.gather(capture_task, return_exceptions=True)
        await context.close()

    if captured:
        print("已捕获成功训练请求，正在写入本地凭证存储…")
        headers, page_url, session_state = captured
        try:
            CredentialStore().save(
                StoredCredentials(
                    headers=headers, page_url=page_url, session_state=session_state
                )
            )
        except CredentialStoreError as exc:
            print(f"捕获成功，但写入本地凭证存储失败：{exc}")
            print("请重跑本脚本；若持续失败，检查钥匙串是否被锁定或拒绝授权。")
            return 3
        print("本轮通过：已捕获成功训练请求，并把认证信息加密保存到当前系统用户的本地凭证存储。")
        return 0
    print("本轮未通过：未观察到符合条件的目标请求；没有保存认证信息。")
    return 2


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--round", type=int, choices=(1, 2), default=1)
    args = parser.parse_args()
    try:
        return asyncio.run(run(args.round))
    except Exception as exc:
        # Exception text from browser/network libraries can contain URLs; keep
        # diagnostics useful while removing URLs and local filesystem paths.
        message = str(exc)
        message = re.sub(r"https?://\S+", "<url>", message)
        message = re.sub(r"[A-Za-z]:\\[^\s\"']+", "<local-path>", message)
        print(f"浏览器探测在“{_PHASE}”阶段失败（{type(exc).__name__}）：{message[:500]}")
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
