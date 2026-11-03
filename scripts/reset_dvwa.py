from __future__ import annotations

import argparse
import re
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar


TOKEN_RE = re.compile(
    r"name=['\"]user_token['\"]\s+value=['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)


def _opener() -> tuple[urllib.request.OpenerDirector, CookieJar]:
    cookies = CookieJar()
    return urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(cookies)
    ), cookies


def _text(opener: urllib.request.OpenerDirector, url: str) -> str:
    with opener.open(url, timeout=20) as response:
        return response.read().decode("utf-8", errors="replace")


def _post(
    opener: urllib.request.OpenerDirector,
    url: str,
    values: dict[str, str],
) -> tuple[str, str]:
    request = urllib.request.Request(
        url,
        data=urllib.parse.urlencode(values).encode("utf-8"),
        method="POST",
    )
    with opener.open(request, timeout=20) as response:
        return response.geturl(), response.read().decode("utf-8", errors="replace")


def reset_dvwa(base_url: str) -> None:
    base = base_url.rstrip("/") + "/"
    setup_url = urllib.parse.urljoin(base, "setup.php")
    login_url = urllib.parse.urljoin(base, "login.php")
    opener, _cookies = _opener()

    setup_page = _text(opener, setup_url)
    setup_token = TOKEN_RE.search(setup_page)
    if not setup_token:
        raise RuntimeError("DVWA setup page did not expose a user_token")
    _post(
        opener,
        setup_url,
        {
            "create_db": "Create / Reset Database",
            "user_token": setup_token.group(1),
        },
    )

    login_page = _text(opener, login_url)
    login_token = TOKEN_RE.search(login_page)
    if not login_token:
        raise RuntimeError("DVWA login page did not expose a user_token")
    final_url, body = _post(
        opener,
        login_url,
        {
            "username": "admin",
            "password": "password",
            "Login": "Login",
            "user_token": login_token.group(1),
        },
    )
    if not final_url.rstrip("/").endswith("/index.php"):
        raise RuntimeError(f"DVWA default-credential login failed at {final_url}")
    if "Damn Vulnerable Web Application" not in body:
        raise RuntimeError("DVWA post-login page did not contain the expected application title")


def main() -> int:
    parser = argparse.ArgumentParser(description="Reset DVWA and verify admin/password login")
    parser.add_argument("--base-url", default="http://127.0.0.1:9100")
    args = parser.parse_args()
    reset_dvwa(args.base_url)
    print(f"DVWA reset OK: {args.base_url.rstrip('/')}/ (admin/password)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
