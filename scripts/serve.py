"""Open Cyber Resilience Authority to other devices. Used by run_wifi.bat and run_public.bat.

    python scripts/serve.py wifi      phones and computers on the same Wi-Fi (http; home networks only)
    python scripts/serve.py public    from anywhere, through a Cloudflare quick tunnel (https)

Both need the owner account, which can only be created on this computer: start run.bat once,
open http://127.0.0.1:8000 and create it. Everyone else then has to sign in with it.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PORT = int(os.environ.get("CYBERSHIELD_PORT", "8000"))
TUNNEL_URL = re.compile(r"https://(?!api\.)[a-z0-9-]+\.trycloudflare\.com")


def stop(message: str) -> None:
    print(f"\n{message}\n")
    sys.exit(1)


def lan_addresses() -> list[str]:
    """This computer's private IPv4 addresses, the one used for the internet first (nothing is sent)."""
    found: list[str] = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("10.255.255.255", 1))
            found.append(probe.getsockname()[0])
    except OSError:
        pass
    try:
        found += socket.gethostbyname_ex(socket.gethostname())[2]
    except OSError:
        pass
    return [a for a in dict.fromkeys(found) if not a.startswith(("127.", "169.254."))]


def require_owner() -> None:
    from backend import auth
    if not auth.account_exists():
        stop("Create your account first: start run.bat, open http://127.0.0.1:8000 on this computer,\n"
             "choose a login and password, then close it and start this again.")


def require_free_port(host: str) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        try:
            probe.bind((host, PORT))
        except OSError:
            stop(f"Port {PORT} is busy. Close the other Cyber Resilience Authority window first.")


def serve(host: str) -> None:
    import uvicorn

    from backend.main import app
    # proxy_headers=False: the sign-in code reads the tunnel's headers itself.
    uvicorn.run(app, host=host, port=PORT, http="h11", ws="none", loop="asyncio", proxy_headers=False)


def wifi() -> None:
    addresses = lan_addresses()
    if not addresses:
        stop("No Wi-Fi or network address was found. Connect this computer to the network and try again.")
    name = socket.gethostname().lower()
    os.environ["CYBERSHIELD_ALLOW_REMOTE"] = "1"
    os.environ["CYBERSHIELD_EXTRA_HOSTS"] = ",".join([*addresses, name, f"{name}.local"])
    require_owner()
    require_free_port("0.0.0.0")
    print("\n  On your phone or another computer on the same Wi-Fi, open:\n")
    for address in addresses:
        print(f"      http://{address}:{PORT}")
    print("\n  Sign in with your login and password. If Windows asks about the firewall, allow")
    print("  PRIVATE networks only. Use this at home: on this link the Wi-Fi is not encrypted by")
    print("  the platform. For other networks use run_public.bat. Press Ctrl+C to stop.\n")
    serve("0.0.0.0")


def public() -> None:
    tool = shutil.which("cloudflared")
    if tool is None:
        stop("The free Cloudflare tunnel program is not installed. Install it once with:\n\n"
             "    winget install --id Cloudflare.cloudflared\n\n"
             "(macOS: brew install cloudflared), open a new window and start this again.")
    require_owner()
    require_free_port("127.0.0.1")
    print("\n  Asking Cloudflare for a public link...")
    tunnel = subprocess.Popen([tool, "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{PORT}"],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    found: list[str] = []
    ready, output = threading.Event(), []

    def watch() -> None:  # keeps reading so the tunnel never blocks on a full pipe
        for line in tunnel.stdout:
            output.append(line)
            del output[:-40]
            match = TUNNEL_URL.search(line)
            if match and not found:
                found.append(match.group(0))
                ready.set()
        ready.set()

    threading.Thread(target=watch, daemon=True).start()
    try:
        ready.wait(90)
        if not found:
            stop("No public link was received. The tunnel said:\n\n" + "".join(output[-15:]))
        from backend import security
        security.EXTRA_HOSTS.add(found[0].removeprefix("https://"))
        print("\n  Your public address (works on any network, also mobile data):\n")
        print(f"      {found[0]}\n")
        print("  Only your login and password open it. The address changes every time you start this.")
        print("  It stays online while this window is open: press Ctrl+C to take it offline.\n")
        serve("127.0.0.1")
    finally:
        tunnel.terminate()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("mode", choices=("wifi", "public"))
    mode = parser.parse_args().mode
    os.chdir(ROOT)
    sys.path.insert(0, str(ROOT))
    wifi() if mode == "wifi" else public()


if __name__ == "__main__":
    main()
