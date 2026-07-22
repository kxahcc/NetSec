#!/usr/bin/env python3
import json
import os
import urllib.error
import urllib.request


API_KEY = os.getenv("DEEPSEEK_API_KEY")
BASE_URL = os.getenv("DEEPSEEK_BASE_URL", "https://api.deepseek.com").rstrip("/")
MODEL = os.getenv("DEEPSEEK_MODEL", "deepseek-v4-pro")
API_PATH = os.getenv("DEEPSEEK_API_PATH", "/chat/completions")


def main() -> None:
    if not API_KEY:
        raise SystemExit("[!] Set DEEPSEEK_API_KEY first. Do not commit it.")

    url = f"{BASE_URL}{API_PATH}"
    payload = {
        "model": MODEL,
        "messages": [
            {
                "role": "user",
                "content": "Reply with exactly: deepseek-ok",
            }
        ],
        "temperature": 0,
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {API_KEY}",
        },
        method="POST",
    )

    print(f"[*] Testing DeepSeek endpoint: {url}")
    with urllib.request.urlopen(req, timeout=120) as resp:
        body = resp.read().decode("utf-8")
        print("[+] DeepSeek API OK")
        print(body[:2000])


if __name__ == "__main__":
    try:
        main()
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise SystemExit(f"[!] DeepSeek HTTP error {exc.code}: {body[:2000]}") from exc
    except urllib.error.URLError as exc:
        raise SystemExit(f"[!] DeepSeek connection failed: {exc}") from exc
