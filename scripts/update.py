#!/usr/bin/env python3
"""Build cnip.srs from the upstream sing-box CN-IP ruleset.

Every run:

1. resolves the hostnames listed in ``targets.txt`` through several DNS
   providers (DoH) and the system resolver;
2. downloads the upstream ``cnip.srs`` (DustinWin/ruleset_geodata);
3. decompiles it with the official ``sing-box`` CLI;
4. removes the resolved real IPs from the CIDR list, splitting a covering
   prefix into the minimal set of prefixes that keeps everything else;
5. compiles ``cnip.srs`` again and verifies that none of the excluded IPs
   is reachable from the produced rule set.

Only the Python standard library and the ``sing-box`` binary are required.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import platform
import socket
import subprocess
import sys
import tarfile
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CACHE = ROOT / ".cache"
SING_BOX_VERSION = "1.14.7"

UPSTREAM_SOURCES = [
    "https://github.com/DustinWin/ruleset_geodata/releases/download/sing-box-ruleset/cnip.srs",
    "https://v6.gh-proxy.org/https://github.com/DustinWin/ruleset_geodata/releases/download/sing-box-ruleset/cnip.srs",
    "https://ghfast.top/https://github.com/DustinWin/ruleset_geodata/releases/download/sing-box-ruleset/cnip.srs",
]

DOH_PROVIDERS = [
    {
        "name": "alidns",
        "url": "https://dns.alidns.com/resolve?name={name}&type={type}",
        "headers": {},
    },
    {
        "name": "dnspod",
        "url": "https://doh.pub/dns-query?name={name}&type={type}",
        "headers": {},
    },
    {
        "name": "google",
        "url": "https://dns.google/resolve?name={name}&type={type}",
        "headers": {},
    },
    {
        "name": "cloudflare",
        "url": "https://cloudflare-dns.com/dns-query?name={name}&type={type}",
        "headers": {"accept": "application/dns-json"},
    },
]

USER_AGENT = "cnip-srs-bot/1.0 (+https://github.com/qlenlen/singbox-cnip)"


# --------------------------------------------------------------------------- #
# HTTP helpers
# --------------------------------------------------------------------------- #
def http_get(url: str, headers: dict | None = None, timeout: int = 25,
             retries: int = 3) -> bytes:
    last_error: Exception | None = None
    for attempt in range(retries):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return response.read()
        except Exception as exc:  # noqa: BLE001 - retried below
            last_error = exc
            if attempt + 1 < retries:
                time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"GET {url} failed: {last_error}")


# --------------------------------------------------------------------------- #
# DNS resolution
# --------------------------------------------------------------------------- #
def normalize_ip(value: str):
    """Return a canonical IP string, unwrapping IPv4-mapped IPv6 addresses."""
    try:
        address = ipaddress.ip_address(value.split("%")[0])
    except ValueError:
        return None
    if address.version == 6 and address.ipv4_mapped:
        return str(address.ipv4_mapped)
    return str(address)


def doh_query(provider: dict, host: str, record_type: str) -> list[str]:
    url = provider["url"].format(name=host, type=record_type)
    payload = json.loads(http_get(url, provider["headers"], timeout=15, retries=2))
    if payload.get("Status") not in (0, None):
        raise RuntimeError(f"DNS status {payload.get('Status')} from {provider['name']}")
    expected = 1 if record_type == "A" else 28
    addresses: list[str] = []
    for answer in payload.get("Answer") or []:
        if answer.get("type") != expected:
            continue
        normalized = normalize_ip(answer["data"])
        if normalized is None:
            continue
        # A record must stay IPv4, AAAA must stay IPv6 after unwrapping.
        if (record_type == "A") != (":" not in normalized):
            continue
        addresses.append(normalized)
    return addresses


def system_resolve(host: str) -> list[str]:
    addresses: list[str] = []
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            for info in socket.getaddrinfo(host, None, family, socket.SOCK_STREAM):
                normalized = normalize_ip(info[4][0])
                if normalized is not None:
                    addresses.append(normalized)
        except OSError:
            continue
    return addresses


def resolve_host(host: str, details: dict) -> set[str]:
    found: set[str] = set()
    sources = details.setdefault(host, {"A": [], "AAAA": [], "sources": {}})

    for provider in DOH_PROVIDERS:
        per_provider = sources["sources"].setdefault(provider["name"], {"A": [], "AAAA": [], "error": None})
        try:
            for record_type in ("A", "AAAA"):
                addresses = sorted(set(doh_query(provider, host, record_type)))
                per_provider[record_type] = addresses
                if record_type == "A":
                    sources["A"] = sorted(set(sources["A"]) | set(addresses))
                else:
                    sources["AAAA"] = sorted(set(sources["AAAA"]) | set(addresses))
                found.update(addresses)
        except Exception as exc:  # noqa: BLE001 - one provider failing is fine
            per_provider["error"] = str(exc)
            print(f"  ! {provider['name']}: {exc}", file=sys.stderr)

    try:
        addresses = sorted(set(system_resolve(host)))
    except Exception as exc:  # noqa: BLE001
        addresses = []
        print(f"  ! system resolver: {exc}", file=sys.stderr)
    if addresses:
        sources["sources"]["system"] = {
            "A": [a for a in addresses if ":" not in a],
            "AAAA": [a for a in addresses if ":" in a],
            "error": None,
        }
        sources["A"] = sorted(set(sources["A"]) | {a for a in addresses if ":" not in a})
        sources["AAAA"] = sorted(set(sources["AAAA"]) | {a for a in addresses if ":" in a})
        found.update(addresses)

    return found


def load_targets(path: Path) -> list[str]:
    targets: list[str] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if line:
            targets.append(line)
    if not targets:
        raise SystemExit(f"No hostnames found in {path}")
    return targets


# --------------------------------------------------------------------------- #
# sing-box binary
# --------------------------------------------------------------------------- #
def sing_box_path() -> Path:
    env = os.environ.get("SING_BOX")
    if env:
        return Path(env)

    CACHE.mkdir(parents=True, exist_ok=True)
    executable = CACHE / f"sing-box-{SING_BOX_VERSION}"
    if executable.exists():
        return executable

    system = {"darwin": "darwin", "linux": "linux"}.get(platform.system().lower())
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(machine)
    if not system or not arch:
        raise SystemExit(f"Unsupported platform: {platform.system()} {machine}")

    name = f"sing-box-{SING_BOX_VERSION}-{system}-{arch}.tar.gz"
    url = f"https://github.com/SagerNet/sing-box/releases/download/v{SING_BOX_VERSION}/{name}"
    archive = CACHE / name
    print(f"Downloading {url}")
    archive.write_bytes(http_get(url, timeout=120))

    with tarfile.open(archive) as tar:
        member = next(m for m in tar.getmembers() if m.name.endswith("/sing-box"))
        handle = tar.extractfile(member)
        assert handle is not None
        executable.write_bytes(handle.read())

    executable.chmod(0o755)
    return executable


def run_sing_box(*args: str) -> None:
    binary = sing_box_path()
    result = subprocess.run([str(binary), *args], capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit(
            f"sing-box {' '.join(args)} failed ({result.returncode})\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )


# --------------------------------------------------------------------------- #
# Upstream rule set
# --------------------------------------------------------------------------- #
def download_upstream() -> tuple[bytes, str]:
    errors = []
    for url in UPSTREAM_SOURCES:
        try:
            data = http_get(url, timeout=90)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{url}: {exc}")
            continue
        if not data.startswith(b"SRS") or len(data) < 1024:
            errors.append(f"{url}: unexpected payload ({len(data)} bytes)")
            continue
        return data, url

    raise SystemExit("Unable to download upstream cnip.srs:\n  " + "\n  ".join(errors))


# --------------------------------------------------------------------------- #
# CIDR arithmetic
# --------------------------------------------------------------------------- #
def split_around(net, ip) -> list:
    """Prefixes covering ``net`` minus the single host ``ip`` (inside net)."""
    pieces = []
    current = net
    while current.prefixlen < current.max_prefixlen:
        left, right = current.subnets(prefixlen_diff=1)
        if ip in left:
            pieces.append(right)
            current = left
        else:
            pieces.append(left)
            current = right
    return pieces


def exclude_ips(cidrs: list[str], ips: list[str]) -> tuple[list[str], int, int]:
    """Remove ``ips`` from ``cidrs``, returning (cidrs, removed, added)."""
    networks = [ipaddress.ip_network(cidr, strict=False) for cidr in cidrs]
    excluded = [ipaddress.ip_address(ip) for ip in ips]

    result = []
    removed = 0
    added = 0
    for network in networks:
        hits = [ip for ip in excluded if ip.version == network.version and ip in network]
        if not hits:
            result.append(network)
            continue

        removed += 1
        remaining = [network]
        for ip in hits:
            next_round = []
            for piece in remaining:
                if ip.version != piece.version or ip not in piece:
                    next_round.append(piece)
                elif piece.prefixlen == piece.max_prefixlen:
                    continue  # the excluded host itself
                else:
                    next_round.extend(split_around(piece, ip))
            remaining = next_round
        added += len(remaining)
        result.extend(remaining)

    unique = {(n.version, int(n.network_address), n.prefixlen): n for n in result}
    ordered = sorted(unique.values(), key=lambda n: (n.version, int(n.network_address), n.prefixlen))
    return [str(n) for n in ordered], removed, added


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def main() -> int:
    targets = load_targets(ROOT / "targets.txt")
    print(f"Resolving {', '.join(targets)}")
    details: dict = {}
    resolved: set[str] = set()
    for host in targets:
        addresses = resolve_host(host, details)
        print(f"  {host}: {', '.join(sorted(addresses)) or 'NO ANSWER'}")
        resolved.update(addresses)

    if not resolved:
        print("ERROR: none of the target hostnames resolved; refusing to touch the rule set.",
              file=sys.stderr)
        return 2

    excluded_ips = sorted(resolved, key=lambda ip: (ipaddress.ip_address(ip).version,
                                                    int(ipaddress.ip_address(ip))))

    upstream_bytes, upstream_url = download_upstream()
    CACHE.mkdir(parents=True, exist_ok=True)
    upstream_srs = CACHE / "upstream.srs"
    upstream_json = CACHE / "upstream.json"
    upstream_srs.write_bytes(upstream_bytes)
    run_sing_box("rule-set", "decompile", str(upstream_srs), "-o", str(upstream_json))

    upstream_doc = json.loads(upstream_json.read_text(encoding="utf-8"))
    if upstream_doc.get("version") != 2:
        raise SystemExit(f"Unexpected upstream rule set version: {upstream_doc.get('version')}")
    unsupported = sorted({key for rule in upstream_doc.get("rules") or []
                          for key in rule if key != "ip_cidr"})
    if unsupported:
        raise SystemExit(f"Upstream format changed, unsupported rule fields: {unsupported}")

    cidrs = []
    for rule in upstream_doc.get("rules") or []:
        cidrs.extend(rule.get("ip_cidr") or [])
    if len(cidrs) < 1000:
        raise SystemExit(f"Upstream rule set looks broken: only {len(cidrs)} CIDRs")

    new_cidrs, removed, added = exclude_ips(cidrs, excluded_ips)

    output_doc = {"version": 2, "rules": [{"ip_cidr": new_cidrs}]}
    json_path = ROOT / "cnip.json"
    json_path.write_text(json.dumps(output_doc, indent=2, ensure_ascii=False) + "\n",
                         encoding="utf-8")

    srs_path = ROOT / "cnip.srs"
    run_sing_box("rule-set", "compile", str(json_path), "-o", str(srs_path))

    # --- verification -----------------------------------------------------
    verify_json = CACHE / "verify.json"
    run_sing_box("rule-set", "decompile", str(srs_path), "-o", str(verify_json))
    verified = json.loads(verify_json.read_text(encoding="utf-8"))
    verified_cidrs = [c for rule in verified["rules"] for c in rule.get("ip_cidr") or []]
    if verified_cidrs != new_cidrs:
        raise SystemExit("Verification failed: compiled rule set differs from cnip.json")

    verified_nets = [ipaddress.ip_network(c, strict=False) for c in verified_cidrs]
    for ip in excluded_ips:
        address = ipaddress.ip_address(ip)
        if any(address.version == net.version and address in net for net in verified_nets):
            raise SystemExit(f"Verification failed: {ip} is still covered by the output")
    if len(verified_cidrs) < len(cidrs) * 0.95:
        raise SystemExit(
            f"Verification failed: output shrank too much ({len(cidrs)} -> {len(verified_cidrs)})")

    srs_bytes = srs_path.read_bytes()
    meta = {
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "singbox_version": SING_BOX_VERSION,
        "targets_file": "targets.txt",
        "upstream": {
            "url": upstream_url,
            "sha256": hashlib.sha256(upstream_bytes).hexdigest(),
            "cidrs": len(cidrs),
        },
        "resolution": details,
        "excluded_ips": excluded_ips,
        "output": {
            "cidrs": len(new_cidrs),
            "sha256": hashlib.sha256(srs_bytes).hexdigest(),
            "bytes": len(srs_bytes),
            "prefixes_removed": removed,
            "prefixes_added": added,
        },
    }
    (ROOT / "data" / "resolved.json").write_text(
        json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"Upstream: {len(cidrs)} CIDRs ({upstream_url})")
    print(f"Excluded: {', '.join(excluded_ips)}")
    print(f"Output:   {len(new_cidrs)} CIDRs, {len(srs_bytes)} bytes -> cnip.srs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
