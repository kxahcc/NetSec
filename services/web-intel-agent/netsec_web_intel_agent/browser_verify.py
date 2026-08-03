#!/usr/bin/env python3
"""Headless browser verification helper for NetSec Agent.

Used by the ``browser_verify`` registry tool to confirm client-side behavior
(XSS/redirect/webshell markers, login flows) with a real Chromium engine.
Requires: pip install playwright && python -m playwright install chromium
"""

from __future__ import annotations

import argparse
import json
import sys


def _run(url: str, script: dict, screenshot: str) -> dict:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        return {
            "ok": False,
            "url": url,
            "error": "playwright not installed",
            "hint": "pip install playwright && python -m playwright install chromium",
            "detail": f"{type(exc).__name__}: {exc}",
        }
    result: dict = {
        "ok": False,
        "url": url,
        "title": "",
        "final_url": "",
        "text_sample": "",
        "error": "",
    }
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page()
            page.goto(url, timeout=30000, wait_until="domcontentloaded")
            for action in (script or {}).get("actions", []):
                kind = action.get("kind")
                if kind == "fill":
                    page.fill(action.get("selector", ""), action.get("value", ""))
                elif kind == "click":
                    page.click(action.get("selector", ""))
                elif kind == "wait":
                    page.wait_for_timeout(int(action.get("ms", 500)))
            result.update(
                {
                    "ok": True,
                    "title": page.title(),
                    "final_url": page.url,
                    "text_sample": page.locator("body").inner_text(timeout=5000)[:2000],
                }
            )
            if screenshot:
                page.screenshot(path=screenshot, full_page=True)
                result["screenshot"] = screenshot
            browser.close()
    except Exception as exc:  # noqa: BLE001 - report browser failures to the agent.
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True)
    parser.add_argument("--script", default="{}")
    parser.add_argument("--screenshot", default="")
    args = parser.parse_args()
    try:
        script = json.loads(args.script or "{}")
    except json.JSONDecodeError:
        script = {}
    result = _run(args.url, script, args.screenshot)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("ok") else 2


if __name__ == "__main__":
    sys.exit(main())
