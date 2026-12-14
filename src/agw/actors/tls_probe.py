"""TLS probes with curl: pin the connect IP, spoof the Host header, choose the CA file."""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

TIMEOUT = 10


def proxied() -> bool:
    return bool(os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy"))


def probe(
    url: str,
    connect_ip: str | None = None,
    host_header: str | None = None,
    cacert: Path | None = None,
) -> dict[str, Any]:
    exe = shutil.which("curl")
    if exe is None:
        raise RuntimeError("curl not found on PATH")
    parts = urlsplit(url)
    argv = [exe, "-sS", "--max-time", str(TIMEOUT), "-o", "/dev/null", "-w", "%{json}"]
    # Behind an explicit proxy (the local stack) the proxy picks the address: --connect-ip has
    # nothing to pin, so only the SNI and Host part of a probe means anything there.
    if connect_ip and not proxied():
        argv += ["--resolve", f"{parts.hostname}:{parts.port or 443}:{connect_ip}"]
    if host_header:
        argv += ["-H", f"Host: {host_header}"]
    with tempfile.TemporaryDirectory() as empty:
        if cacert:
            # Trust this file only: curl otherwise still reads its default CA path, which holds
            # the lab root, so a pinned client would accept the gateway's minted certificate.
            argv += ["--cacert", str(cacert), "--capath", empty]
        proc = subprocess.run([*argv, url], capture_output=True, text=True, check=False)  # noqa: S603
    try:
        info = json.loads(proc.stdout)
    except ValueError:
        info = {}
    return {
        "ok": proc.returncode == 0,
        "curl_exit": proc.returncode,
        "http_code": info.get("http_code") or info.get("response_code"),
        "ssl_verify_result": info.get("ssl_verify_result"),
        "remote_ip": info.get("remote_ip"),
        "error": proc.stderr.strip() or None,
    }
