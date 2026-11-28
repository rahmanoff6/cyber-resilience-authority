"""Manual smoke test against a RUNNING Cyber Resilience Authority server (replaces the old root-level scripts).

    python scripts/smoke_test.py [--base http://127.0.0.1:8000]

It records real scans in that server's database. Not collected by pytest.
"""
import argparse
import getpass
import json

import httpx

CASES = [
    ("/api/text/check", {"text": "Dear user, your account has been suspended. Click here immediately to verify your password."}),
    ("/api/text/check", {"text": "Hi there, just checking in. How are you doing today?"}),
    ("/api/url/check", {"url": "http://192.168.1.1.evil.com.paypa1.com/login?verify=true"}),
    ("/api/url/check", {"url": "https://github.com/login"}),
    ("/api/ransomware/check", {"text": "Your files have been encrypted. vssadmin delete shadows /all /quiet. Pay 0.5 BTC."}),
    ("/api/ransomware/check", {"text": "This report discusses WannaCry history; no infection was observed."}),
]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:8000")
    base = parser.parse_args().base
    with httpx.Client(base_url=base, timeout=300) as client:
        login = {"username": input("Login: "), "password": getpass.getpass("Password: ")}
        client.post("/api/auth/login", json=login).raise_for_status()
        print(json.dumps(client.get("/api/health").json()["ai"], indent=2))
        for path, payload in CASES:
            r = client.post(path, json=payload)
            try:
                body = r.json()
            except ValueError:
                body = {}
            if not isinstance(body, dict):
                body = {}
            # Failed requests (422/429/500) have no risk_level; print them instead of crashing.
            detail = "" if r.is_success else f"  detail={str(body.get('detail', r.text))[:120]!r}"
            print(f"{r.status_code} {path:24} risk={str(body.get('risk_level')):8} "
                  f"status={str(body.get('analysis_status')):9} ai={(body.get('ai') or {}).get('status')}  "
                  f"{list(payload.values())[0][:60]!r}{detail}")


if __name__ == "__main__":
    main()
