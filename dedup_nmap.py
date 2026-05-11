#!/usr/bin/env python3
"""Deduplicate hosts from Nmap CSV exports by service signature.

Unlike the web-only target extraction in llmreaper, this deduplicates
ALL systems regardless of service type.  Hosts with identical open-port
service fingerprints are grouped together and a single representative
IP is kept per group.

Usage:
    python dedup_nmap.py INPUT.csv [INPUT2.csv ...] [-o hosts.txt]
    python dedup_nmap.py INPUT.csv --mode port        # coarse: protocol+port only
    python dedup_nmap.py INPUT.csv --mode service     # + service/product/version
    python dedup_nmap.py INPUT.csv --mode detailed    # + tunnel + SSL cert identity
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_SPACE_RE = re.compile(r"\s+")


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class NmapRow:
    ip: str
    hostname: str
    port: int
    protocol: str
    state: str
    service: str
    product: str
    version: str
    extra_info: str
    tunnel: str
    scripts: str

    @property
    def host(self) -> str:
        return self.hostname or self.ip


@dataclass
class HostGroup:
    fingerprint: str
    representative: str
    members: list[str]
    ports: list[dict[str, str]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "representative": self.representative,
            "members": self.members,
            "ports": self.ports,
        }


# ---------------------------------------------------------------------------
# CSV reading
# ---------------------------------------------------------------------------

def _clean(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _norm(value: str) -> str:
    return _SPACE_RE.sub(" ", value.strip().lower())


def read_rows(csv_paths: list[str | Path]) -> list[NmapRow]:
    rows: list[NmapRow] = []
    for path in csv_paths:
        with Path(path).open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            for raw in reader:
                try:
                    port = int((_clean(raw.get("port"))).strip())
                except ValueError:
                    continue
                state = _clean(raw.get("state")).lower()
                if state != "open":
                    continue
                rows.append(NmapRow(
                    ip=_clean(raw.get("ip")),
                    hostname=_clean(raw.get("hostname")),
                    port=port,
                    protocol=_clean(raw.get("protocol")).lower(),
                    state=state,
                    service=_clean(raw.get("service")),
                    product=_clean(raw.get("product")),
                    version=_clean(raw.get("version")),
                    extra_info=_clean(raw.get("extra_info")),
                    tunnel=_clean(raw.get("tunnel")).lower(),
                    scripts=_clean(raw.get("scripts")),
                ))
    return rows


# ---------------------------------------------------------------------------
# Signature / fingerprinting
# ---------------------------------------------------------------------------

def _ssl_cert_identity(scripts: str) -> str:
    parts = []
    for label in ("Subject", "Issuer", "Subject Alternative Name"):
        match = re.search(rf"{re.escape(label)}:\s*([^;]+)", scripts, re.IGNORECASE)
        parts.append(match.group(1).strip() if match else "")
    if not any(parts):
        return ""
    return "|".join(parts)


def _row_signature(row: NmapRow, mode: str) -> tuple[Any, ...]:
    if mode == "port":
        return (row.protocol, row.port)
    elif mode == "service":
        return (
            row.protocol,
            row.port,
            _norm(row.service),
            _norm(row.product),
            _norm(row.version),
        )
    else:  # detailed
        return (
            row.protocol,
            row.port,
            _norm(row.service),
            _norm(row.product),
            _norm(row.version),
            _norm(row.tunnel),
            _ssl_cert_identity(row.scripts),
        )


def _host_signature(rows: list[NmapRow], mode: str) -> tuple[Any, ...]:
    parts: set[tuple[Any, ...]] = set()
    for row in rows:
        parts.add(_row_signature(row, mode))
    return tuple(sorted(parts))


def _fingerprint(sig: tuple[Any, ...]) -> str:
    raw = json.dumps(sig, sort_keys=True, default=str)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Grouping / representative selection
# ---------------------------------------------------------------------------

def _looks_like_ip(host: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host))


def _choose_representative(
    hosts: list[str],
    rows_by_host: dict[str, list[NmapRow]],
) -> str:
    """Pick the best representative: prefer hostname over IP, then most ports."""
    def score(host: str) -> tuple[int, int, str]:
        hostname_bonus = 0 if _looks_like_ip(host) else -1
        return (hostname_bonus, -len(rows_by_host[host]), host)
    return sorted(hosts, key=score)[0]


def _port_summary(rows: list[NmapRow]) -> list[dict[str, str]]:
    seen: set[tuple[str, int]] = set()
    result: list[dict[str, str]] = []
    for r in sorted(rows, key=lambda r: (r.protocol, r.port)):
        key = (r.protocol, r.port)
        if key in seen:
            continue
        seen.add(key)
        entry: dict[str, str] = {
            "port": f"{r.port}/{r.protocol}",
            "service": r.service,
        }
        if r.product:
            entry["product"] = r.product
        if r.version:
            entry["version"] = r.version
        if r.tunnel:
            entry["tunnel"] = r.tunnel
        result.append(entry)
    return result


# ---------------------------------------------------------------------------
# Main dedup
# ---------------------------------------------------------------------------

def dedup(
    csv_paths: list[str | Path],
    *,
    mode: str = "service",
) -> tuple[list[HostGroup], dict[str, Any]]:
    mode = mode.lower()
    if mode not in {"port", "service", "detailed"}:
        raise ValueError("mode must be one of: port, service, detailed")

    rows = read_rows(csv_paths)

    rows_by_host: dict[str, list[NmapRow]] = defaultdict(list)
    for row in rows:
        if row.host:
            rows_by_host[row.host].append(row)

    hosts = sorted(rows_by_host.keys())

    groups_by_sig: dict[tuple[Any, ...], list[str]] = {}
    for host in hosts:
        sig = _host_signature(rows_by_host[host], mode)
        groups_by_sig.setdefault(sig, []).append(host)

    groups: list[HostGroup] = []
    for sig, members in sorted(groups_by_sig.items(), key=lambda item: sorted(item[1])[0]):
        sorted_members = sorted(members)
        rep = _choose_representative(sorted_members, rows_by_host)
        groups.append(HostGroup(
            fingerprint=_fingerprint(sig),
            representative=rep,
            members=sorted_members,
            ports=_port_summary(rows_by_host[rep]),
        ))

    stats = {
        "mode": mode,
        "input_rows": len(rows),
        "unique_hosts": len(hosts),
        "deduped_groups": len(groups),
        "collapsed": len(hosts) - len(groups),
    }
    return groups, stats


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Deduplicate hosts from Nmap CSV exports by service signature.",
    )
    parser.add_argument(
        "csv_files",
        nargs="+",
        help="one or more Nmap/Alohomara CSV exports",
    )
    parser.add_argument(
        "-o", "--out",
        default="deduped_hosts.txt",
        help="output file for deduplicated host list (default: deduped_hosts.txt)",
    )
    parser.add_argument(
        "--groups-out",
        default=None,
        help="write group details to this JSON file (default: <out>.groups.json)",
    )
    parser.add_argument(
        "--mode",
        choices=["port", "service", "detailed"],
        default="service",
        help="signature mode: port | service (default) | detailed",
    )
    parser.add_argument(
        "--representatives-only",
        action="store_true",
        help="only output one host per group instead of all members",
    )
    args = parser.parse_args()

    for path in args.csv_files:
        if not Path(path).is_file():
            print(f"error: file not found: {path}", file=sys.stderr)
            sys.exit(1)

    groups, stats = dedup(args.csv_files, mode=args.mode)

    # Write host list
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if args.representatives_only:
        host_lines = sorted(g.representative for g in groups)
    else:
        host_lines = sorted({h for g in groups for h in g.members})
    out_path.write_text(
        "\n".join(host_lines) + "\n",
        encoding="utf-8",
    )

    # Write groups JSON
    groups_out = args.groups_out or str(out_path) + ".groups.json"
    groups_path = Path(groups_out)
    groups_path.parent.mkdir(parents=True, exist_ok=True)
    doc = {
        "summary": stats,
        "groups": [g.to_dict() for g in groups],
    }
    groups_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    # Print summary
    print(f"mode:           {stats['mode']}")
    print(f"input rows:     {stats['input_rows']}")
    print(f"unique hosts:   {stats['unique_hosts']}")
    print(f"deduped groups: {stats['deduped_groups']}")
    print(f"collapsed:      {stats['collapsed']} hosts removed as duplicates")
    print(f"wrote {len(host_lines)} hosts to {out_path}", end="")
    if args.representatives_only:
        print(" (representatives only)")
    else:
        print(f" (all members; use --representatives-only for {stats['deduped_groups']})")
    print(f"wrote group details to {groups_path}")


if __name__ == "__main__":
    main()
