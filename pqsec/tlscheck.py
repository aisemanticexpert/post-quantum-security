"""Does a server negotiate a post-quantum key exchange? One TLS 1.3 handshake with OpenSSL 3.5+,
offering the hybrid group X25519MLKEM768 first."""
import os
import re
import shutil
import subprocess

PQ_GROUP = "X25519MLKEM768"
CANDIDATES = ("/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl")


def openssl_path():
    for p in CANDIDATES + (shutil.which("openssl") or "",):
        if p and os.path.exists(p):
            try:
                out = subprocess.run([p, "version"], capture_output=True, text=True, timeout=10).stdout
            except (OSError, subprocess.TimeoutExpired):
                continue
            m = re.match(r"OpenSSL (\d+)\.(\d+)", out)
            if m and (int(m.group(1)), int(m.group(2))) >= (3, 5):
                return p
    return None


def tls_group(host, port=443, timeout=20):
    """-> {"host", "group", "post_quantum", "detail"}; group is None when the check could not run."""
    exe = openssl_path()
    if exe is None:
        return {"host": host, "group": None, "post_quantum": None, "detail": "needs the OpenSSL 3.5+ command"}
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
        return {"host": host, "group": None, "post_quantum": None, "detail": "not a host name"}
    try:
        p = subprocess.run([exe, "s_client", "-connect", "%s:%d" % (host, int(port)), "-servername", host,
                            "-groups", PQ_GROUP + ":X25519", "-brief"], input="", capture_output=True, text=True,
                           timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"host": host, "group": None, "post_quantum": None, "detail": str(e)[:120]}
    m = re.search(r"(?:Negotiated TLS1\.3 group|Peer Temp Key|Server Temp Key):\s*([^\s,]+)", p.stdout + p.stderr)
    v = "" if "version: TLSv1.3" in p.stdout + p.stderr else "older than TLS 1.3, "
    if not m:
        return {"host": host, "group": None, "post_quantum": False, "detail": "no TLS handshake"}
    return {"host": host, "group": m.group(1), "post_quantum": m.group(1) == PQ_GROUP, "detail": v + m.group(1)}
