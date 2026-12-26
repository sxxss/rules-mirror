#!/usr/bin/env python3
"""Convert public MetaCubeX/meta-rules-dat (@meta) lists to Loon & Quantumult X formats."""

import concurrent.futures
import ipaddress
import os
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOON_DIR = ROOT / "Loon"
QX_DIR = ROOT / "QuantumultX"

UPSTREAM_BASES = [
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo",
    "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo",
]

DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")

# (output_name, geosite_sources, geoip_sources, loon_ip_no_resolve, min_expected_rules)
TARGETS = [
    ("Anthropic", ["anthropic"], [], True, 10),
    (
        "AI",
        [
            "openai",
            "google-gemini",
            "cursor",
            "perplexity",
            "xai",
            "apple-intelligence",
            "category-ai-!cn",
        ],
        [],
        True,
        150,
    ),
    ("Telegram", ["telegram"], ["telegram"], True, 20),
    ("PayPal", ["paypal"], [], True, 100),
    ("Bilibili", ["bilibili"], [], True, 20),
    ("Steam", ["steam"], [], True, 20),
    ("Bahamut", ["bahamut"], [], True, 3),
    (
        "Media",
        [
            "netflix",
            "disney",
            "spotify",
            "tiktok",
            "hbo",
            "twitch",
            "primevideo",
            "dazn",
            "bbc",
            "abema",
        ],
        [],
        True,
        200,
    ),
    ("GitHub", ["github"], [], True, 20),
    ("Google", ["youtube", "google"], [], True, 500),
    ("Apple", ["apple"], [], True, 500),
    ("Microsoft", ["microsoft"], [], True, 200),
    ("DLsite", ["dlsite"], [], True, 5),
    ("GFW", ["gfw"], [], True, 1000),
    ("CN", ["cn"], [], True, 50000),
    ("CN_Lite", ["geolocation-cn", "tld-cn"], [], True, 5000),
    ("CN_IP", [], ["cn"], True, 2000),
]


def fetch_text(rel_path: str) -> list[str]:
    last_err = None
    # Prefer jsDelivr locally if PREFER_CDN=1; GitHub Actions prefers raw.githubusercontent.com
    bases = list(reversed(UPSTREAM_BASES)) if os.environ.get("PREFER_CDN") == "1" else UPSTREAM_BASES
    for base in bases:
        url = f"{base}/{rel_path}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "rules-mirror/1.0"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                if resp.status == 200:
                    return [l.strip() for l in resp.read().decode("utf-8").splitlines() if l.strip()]
        except Exception as exc:
            last_err = exc
    raise RuntimeError(f"Failed to fetch {rel_path}: {last_err}")


def convert_domain_lines(raw_lines: list[str]) -> tuple[list[str], list[str]]:
    suffixes: set[str] = set()
    exacts: set[str] = set()
    for line in raw_lines:
        if line.startswith("#"):
            continue
        if line.startswith("+."):
            dom = line[2:].lower().strip(".")
            if DOMAIN_RE.fullmatch(dom):
                suffixes.add(dom)
        elif line.startswith("full:"):
            dom = line[5:].lower().strip(".")
            if DOMAIN_RE.fullmatch(dom):
                exacts.add(dom)
        elif ":" not in line and "*" not in line:
            dom = line.lower().strip(".")
            if DOMAIN_RE.fullmatch(dom):
                exacts.add(dom)
    # Remove exact domains already covered by an identical suffix rule
    exacts -= suffixes
    return sorted(suffixes), sorted(exacts)


def convert_ipv4_lines(raw_lines: list[str]) -> list[str]:
    cidrs: list[ipaddress.IPv4Network] = []
    for line in raw_lines:
        if line.startswith("#") or ":" in line:
            continue
        try:
            net = ipaddress.IPv4Network(line, strict=False)
            cidrs.append(net)
        except ValueError:
            continue
    collapsed = list(ipaddress.collapse_addresses(cidrs))
    return [str(net) for net in collapsed]


def build_all() -> None:
    needed_geosite = sorted({s for _, gs, _, _, _ in TARGETS for s in gs})
    needed_geoip = sorted({s for _, _, gi, _, _ in TARGETS for s in gi})

    jobs = [f"geosite/{s}.list" for s in needed_geosite] + [f"geoip/{s}.list" for s in needed_geoip]
    cache: dict[str, list[str]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        futs = {pool.submit(fetch_text, p): p for p in jobs}
        for fut in concurrent.futures.as_completed(futs):
            p = futs[fut]
            cache[p] = fut.result()

    LOON_DIR.mkdir(parents=True, exist_ok=True)
    QX_DIR.mkdir(parents=True, exist_ok=True)

    summary = []
    for name, gs_list, gi_list, loon_no_resolve, min_rules in TARGETS:
        raw_dom: list[str] = []
        for s in gs_list:
            raw_dom.extend(cache[f"geosite/{s}.list"])
        raw_ip: list[str] = []
        for s in gi_list:
            raw_ip.extend(cache[f"geoip/{s}.list"])

        suffixes, exacts = convert_domain_lines(raw_dom)
        # Ensure CN_Lite explicitly includes .cn TLD
        if name == "CN_Lite" and "cn" not in suffixes:
            suffixes = sorted(set(suffixes) | {"cn"})
        ipv4s = convert_ipv4_lines(raw_ip)

        total = len(suffixes) + len(exacts) + len(ipv4s)
        if total < min_rules:
            raise RuntimeError(f"Sanity check failed for {name}: got {total} rules, expected >= {min_rules}")

        loon_lines = [f"# {name} ({total} rules; source: MetaCubeX/meta-rules-dat)"]
        qx_lines = [f"# {name} ({total} rules; source: MetaCubeX/meta-rules-dat)"]

        for d in suffixes:
            loon_lines.append(f"DOMAIN-SUFFIX,{d}")
            qx_lines.append(f"host-suffix, {d}")
        for d in exacts:
            loon_lines.append(f"DOMAIN,{d}")
            qx_lines.append(f"host, {d}")
        for c in ipv4s:
            if loon_no_resolve:
                loon_lines.append(f"IP-CIDR,{c},no-resolve")
            else:
                loon_lines.append(f"IP-CIDR,{c}")
            qx_lines.append(f"ip-cidr, {c}")

        (LOON_DIR / f"{name}.list").write_text("\n".join(loon_lines) + "\n", encoding="utf-8")
        (QX_DIR / f"{name}.list").write_text("\n".join(qx_lines) + "\n", encoding="utf-8")
        summary.append((name, len(suffixes), len(exacts), len(ipv4s), total))

    print(f"Built {len(summary)} rule lists for Loon/ and QuantumultX/:")
    for name, ns, ne, ni, tot in summary:
        print(f"  {name:12s} | total={tot:6d} (suffix={ns:6d}, exact={ne:4d}, ipv4={ni:4d})")


if __name__ == "__main__":
    build_all()
