#!/usr/bin/env python3
import json
import os
import urllib.error
import urllib.request


BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://192.168.78.1:11435").rstrip("/")
MODEL = os.getenv("OLLAMA_MODEL", "DeepHat/DeepHat-V1-7B")
TEST_MODE = os.getenv("OLLAMA_TEST_MODE", "generate").lower()
STOP_SENTINEL = os.getenv("OLLAMA_STOP_SENTINEL", "<END>")


def post_json(path: str, payload: dict) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{BASE_URL}{path}",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        return json.loads(resp.read().decode("utf-8"))


def get_json(path: str) -> dict:
    with urllib.request.urlopen(f"{BASE_URL}{path}", timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def extract_first_json(text: str):
    stripped = text.strip()
    if stripped.endswith(STOP_SENTINEL):
        stripped = stripped[: -len(STOP_SENTINEL)].rstrip()

    start = stripped.find("{")
    if start == -1:
        return None, stripped

    decoder = json.JSONDecoder()
    try:
        obj, end = decoder.raw_decode(stripped[start:])
        trailing = stripped[start + end :].strip()
        return obj, trailing
    except json.JSONDecodeError:
        return None, stripped


def main() -> None:
    print(f"[*] Checking Ollama at {BASE_URL}")
    tags = get_json("/api/tags")
    print("[+] /api/tags OK")
    print(json.dumps(tags, ensure_ascii=False, indent=2)[:2000])

    if TEST_MODE != "generate":
        print("[!] This model reports completion-only capability in Ollama. "
              "Use OLLAMA_TEST_MODE=generate for the main check.")

    print(f"[*] Testing model via /api/generate: {MODEL}")
    gen_result = post_json(
        "/api/generate",
        {
            "model": MODEL,
            "stream": False,
            "format": "json",
            "system": (
                "Return only valid JSON with a single key reply. "
                "Do not add any text outside the JSON object. "
                f"End with {STOP_SENTINEL}."
            ),
            "options": {
                "temperature": 0.0,
                "top_p": 0.1,
                "repeat_penalty": 1.0,
                "num_predict": 32,
                "stop": [STOP_SENTINEL],
            },
            "prompt": (
                "Reply with {\"reply\":\"ollama-ok\"} and then "
                f"{STOP_SENTINEL}."
            ),
        },
    )
    print("[+] /api/generate OK")
    print(json.dumps(gen_result, ensure_ascii=False, indent=2)[:2000])

    response_text = gen_result.get("response", "")
    parsed, trailing = extract_first_json(response_text)
    if parsed is not None:
        print("[+] Parsed first JSON object:")
        print(json.dumps(parsed, ensure_ascii=False, indent=2))
        if trailing:
            print("[!] Trailing text after first JSON object was detected:")
            print(trailing[:1000])
    else:
        print("[!] Could not parse a JSON object from the response text.")
        print(response_text[:1000])


if __name__ == "__main__":
    try:
        main()
    except urllib.error.URLError as exc:
        raise SystemExit(f"[!] Ollama connection failed: {exc}") from exc
