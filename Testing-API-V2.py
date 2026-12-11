#!/usr/bin/env python3
"""
Admin Pages KPI - straight from the Recorded Future ASI API
===========================================================
Needs:   RF_API_KEY (env var)  +  Project ID (--project-id or RF_PROJECT_ID)
Keep this file in the SAME folder as rf_admin_pages_csv_kpi.py - the exclusion, HTTP-200 validation
and Excel-output stages are shared with the CSV script so both produce identical reports.

Flow
  1. find the "admin page" exposure signature IDs   GET  /v2/projects/{id}/exposures?query=admin
  2. fetch the assets that carry them (+ tags,      POST /v2/projects/{id}/assets/_search
     open ports, IP, last-seen)                      (enrichments: custom_tags, open_tcp_ports, exposures)
  3. shape rows -> same columns as the CSV script
  4. exclusions (Excel) -> HTTP 200 check -> Final Excel

Credentials: put RF_API_KEY=... and RF_PROJECT_ID=... in a file named .env next to this script
(or set them as environment variables).

Windows (cmd):
  set RF_API_KEY=your_key_here
  python rf_admin_pages_api_kpi.py --project-id <PROJECT_UUID> --list-signatures     (step 1 only: see what matched)
  python rf_admin_pages_api_kpi.py --project-id <PROJECT_UUID> --dump-raw raw.json --limit-assets 5   (trial)
  python rf_admin_pages_api_kpi.py --project-id <PROJECT_UUID> --exclusions exclusions.xlsx            (full run)
"""
import argparse
import json
import logging
import os
import re
import sys
import time
from datetime import datetime

import pandas as pd
import requests

try:
    from rf_admin_pages_csv_kpi import (load_dotenv, apply_exclusions, build_final_dataset, build_target_url, clean,
                                        check_all_urls, load_exclusions, norm_domain, norm_port,
                                        write_excel)
except ImportError:
    sys.exit("Put rf_admin_pages_csv_kpi.py in the same folder as this script (shared exclusion/validation code).")

load_dotenv()          # picks up RF_API_KEY, RF_PROJECT_ID etc. from a .env file in the current folder
log = logging.getLogger("admin_pages_api")
BASE_URL = os.getenv("RF_BASE_URL", "https://api.securitytrails.com/v2")
# A signature is treated as an "Admin page" signature when its name / id / description contains one of these
ADMIN_KEYWORDS = [k.strip().lower() for k in os.getenv("RF_ADMIN_KEYWORDS", "admin,control panel,management console").split(",") if k.strip()]

# Where to look inside an exposure's `details` / evidence for the page URL and the page title.
# If your --dump-raw output shows different key names, add them here (this is the only mapping to adjust).
URL_KEYS = ["url", "target_url", "uri", "page_url", "admin_url", "location", "path", "target"]
TITLE_KEYS = ["page_name", "title", "page_title", "admin_page", "application", "product"]


# ----------------------------------------------------------------------------- API client (retrieval only)
class ASIClient:
    def __init__(self, api_key, base=BASE_URL, retries=5, timeout=90):
        self.base, self.retries, self.timeout = base.rstrip("/"), retries, timeout
        self.s = requests.Session()
        self.s.headers.update({"apikey": api_key, "Accept": "application/json", "Content-Type": "application/json"})

    def _call(self, method, path, **kw):
        for attempt in range(1, self.retries + 1):
            try:
                r = self.s.request(method, self.base + path, timeout=self.timeout, **kw)
                if r.status_code in (429, 500, 502, 503, 504):
                    wait = int(r.headers.get("Retry-After", 2 ** attempt))
                    log.warning("HTTP %s on %s - retry %d/%d in %ss", r.status_code, path, attempt, self.retries, wait)
                    time.sleep(wait)
                    continue
                if r.status_code in (401, 403):
                    sys.exit(f"HTTP {r.status_code}: API key rejected or not allowed to read this project.")
                r.raise_for_status()
                return r.json()
            except requests.RequestException as exc:
                if attempt == self.retries:
                    raise
                log.warning("Request error (%s) - retry %d/%d", exc, attempt, self.retries)
                time.sleep(2 ** attempt)

    def projects(self):
        return as_list(self._call("GET", "/projects"))

    def exposure_signatures(self, project_id, query=None):
        out, cursor = [], None
        while True:
            params = {"limit": 1000}
            if query:
                params["query"] = query
            if cursor:
                params["cursor"] = cursor
            page = self._call("GET", f"/projects/{project_id}/exposures", params=params)
            out.extend(as_list(page))
            cursor = next_cursor(page)
            if not cursor:
                return out

    def search_assets(self, project_id, signature_ids, enrichments, limit=1000):
        body = {"filter": {"exposure_properties": {"signature_id": {"in": list(signature_ids)}}},
                "pagination": {"limit": limit}, "enrichments": enrichments}
        while True:
            page = self._call("POST", f"/projects/{project_id}/assets/_search", json=body)
            for a in as_list(page):
                yield a
            cur = next_cursor(page)
            if not cur:
                return
            body["pagination"]["next_cursor"] = cur


# ----------------------------------------------------------------------------- small helpers
def as_list(payload):
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for k in ("data", "assets", "exposures", "projects", "items", "results"):
            if isinstance(payload.get(k), list):
                return payload[k]
    return []


def next_cursor(payload):
    if isinstance(payload, dict):
        meta = payload.get("meta") or {}
        return (meta.get("pagination") or {}).get("next_cursor") or payload.get("next_cursor")
    return None


def deep_find(obj, keys):
    """First non-empty scalar found under any of `keys` (checked in priority order) anywhere in obj."""
    for key in keys:
        stack = [obj]
        while stack:
            cur = stack.pop(0)
            if isinstance(cur, dict):
                for k, v in cur.items():
                    if k.lower() == key and isinstance(v, (str, int, float)) and str(v).strip():
                        return str(v).strip()
                stack.extend(v for v in cur.values() if isinstance(v, (dict, list)))
            elif isinstance(cur, list):
                stack.extend(x for x in cur if isinstance(x, (dict, list)))
    return ""


def target_path_or_url(raw):
    """details may hold a full URL, a bare path, or a 'host:port' string. Return a full URL or a path."""
    raw = clean(raw)
    if re.match(r"^[a-z][a-z0-9+.-]*://", raw, re.I) or raw.startswith("/"):
        return raw
    if re.match(r"^[\w.\-\[\]:]+(:\d+)?(/.*)?$", raw):          # host[:port][/path]
        return "/" + raw.split("/", 1)[1] if "/" in raw else ""
    return "/" + raw.lstrip("/") if raw else ""


# ----------------------------------------------------------------------------- step 1: signatures
def find_admin_signatures(client, project_id):
    found = {}
    for kw in ADMIN_KEYWORDS:
        for item in client.exposure_signatures(project_id, query=kw):
            sig = item.get("signature", item) if isinstance(item, dict) else {}
            sid = clean(sig.get("id") or sig.get("signature_id"))
            if not sid:
                continue
            blob = f"{sid} {sig.get('name', '')} {sig.get('description', '')}".lower()
            if any(k in blob for k in ADMIN_KEYWORDS):
                found[sid] = {"name": clean(sig.get("name")) or sid,
                              "assets": item.get("affected_assets") or item.get("asset_count") or item.get("count") or ""}
    return found


# ----------------------------------------------------------------------------- step 2/3: assets -> rows
def port_index(asset):
    """port -> (ip, seen_at) taken from scanned_ips[].open_ports[].instances[] (latest scan wins)."""
    idx = {}
    for sip in asset.get("scanned_ips") or []:
        for p in sip.get("open_ports") or []:
            for inst in p.get("instances") or [{}]:
                seen = inst.get("seen_at") or sip.get("last_scanned_at") or ""
                ip = inst.get("seen_ip") or sip.get("ip") or ""
                port = p.get("port")
                if port is not None and (port not in idx or seen > idx[port][1]):
                    idx[port] = (ip, seen)
    return idx


def asset_ips(asset):
    ips = list(asset.get("resolved_ips") or [])
    if not ips:
        for rec in asset.get("dns_records") or []:
            if rec.get("record_type") in ("A", "AAAA"):
                ips += [str(v.get("value")) for v in rec.get("value") or [] if v.get("value")]
    return ips


def asset_to_rows(asset, admin_ids, sig_names):
    host = norm_domain(asset.get("name") or asset.get("id"))
    tags = ", ".join(str(t) for t in (asset.get("custom_tags") or []))
    pidx = port_index(asset)
    rows = []
    for exp in asset.get("exposures") or []:
        if str(exp.get("id")) not in admin_ids:
            continue
        for inst in exp.get("instances") or [{}]:
            port = norm_port(inst.get("port_number"))
            ctx = {"details": exp.get("details"), "instance": inst}
            raw_target = deep_find(ctx, URL_KEYS)
            ip, seen = pidx.get(inst.get("port_number"), ("", ""))
            rows.append({
                "custom_tags": tags,
                "Domain name": host,
                "Apex domain": norm_domain(asset.get("apex_domain")),
                "Target URL": build_target_url("", host, port, target_path_or_url(raw_target)),
                "Webpage name": deep_find(ctx, TITLE_KEYS) or sig_names.get(str(exp.get("id")), ""),
                "IP Address": ip or (", ".join(asset_ips(asset))),
                "Last seen": seen or clean(asset.get("last_scanned_at")),
                "Open Port number": port,
                "ASN": "", "ASN owner": "",
            })
    return rows


# ----------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Admin Pages KPI via Recorded Future ASI API")
    ap.add_argument("--project-id", default=os.getenv("RF_PROJECT_ID"), help="or set RF_PROJECT_ID in .env")
    ap.add_argument("--exclusions", help="Excel with 'Domain name' and 'Open Port number' (default: exclusions.xlsx if present)")
    ap.add_argument("--match-apex", action="store_true")
    ap.add_argument("--signature-ids", help="Comma-separated signature IDs to use instead of keyword discovery")
    ap.add_argument("--list-signatures", action="store_true", help="Only list the matched admin-page signatures, then exit")
    ap.add_argument("--dump-raw", help="Write first 3 raw asset records to this JSON file (for field mapping checks)")
    ap.add_argument("--limit-assets", type=int, help="Trial: process only N assets")
    ap.add_argument("--output", default=f"admin_pages_kpi_api_{datetime.now():%Y%m%d}.xlsx")
    ap.add_argument("--workers", type=int, default=30)
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--follow-redirects", action="store_true")
    ap.add_argument("--curl-crosscheck", action="store_true")
    ap.add_argument("--only-200", action="store_true", help="Old behaviour: keep only HTTP 200 sites in Final Dataset")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    key = os.getenv("RF_API_KEY")
    if not key:
        sys.exit("Set RF_API_KEY first (Windows: set RF_API_KEY=your_key).")
    client = ASIClient(key)

    project_id = args.project_id
    if not project_id:
        projs = client.projects()
        if len(projs) == 1:
            project_id = str(projs[0].get("id") or projs[0].get("project_id"))
            log.info("Only one project visible - using %s", project_id)
        else:
            for p in projs:
                print(p.get("id") or p.get("project_id"), "-", p.get("name"))
            sys.exit("Multiple projects visible - re-run with --project-id <id>.")

    # 1) signatures
    if args.signature_ids:
        sigs = {s.strip(): {"name": s.strip(), "assets": ""} for s in args.signature_ids.split(",") if s.strip()}
    else:
        sigs = find_admin_signatures(client, project_id)
    print(f"\nAdmin-page signatures ({len(sigs)}):")
    for sid, m in sigs.items():
        print(f"  {sid:45s} {m['name']}  (assets: {m['assets']})")
    if args.list_signatures:
        return
    if not sigs:
        sys.exit("No admin-page signatures matched. Run --list-signatures, adjust RF_ADMIN_KEYWORDS or pass --signature-ids.")
    admin_ids = set(sigs)
    sig_names = {k: v["name"] for k, v in sigs.items()}

    # 2) assets
    enrich = ["custom_tags", "open_tcp_ports", "exposures", "exposure_instance_details"]
    rows, raw, n = [], [], 0
    for asset in client.search_assets(project_id, admin_ids, enrich):
        n += 1
        if args.dump_raw and len(raw) < 3:
            raw.append(asset)
        rows.extend(asset_to_rows(asset, admin_ids, sig_names))
        if args.limit_assets and n >= args.limit_assets:
            break
    log.info("%d assets fetched -> %d admin-page rows", n, len(rows))
    if args.dump_raw:
        with open(args.dump_raw, "w", encoding="utf-8") as fh:
            json.dump(raw, fh, indent=2, default=str)
        log.info("Raw sample written to %s", args.dump_raw)
    if not rows:
        sys.exit("No rows produced. Check --dump-raw output and the URL_KEYS / TITLE_KEYS mapping.")

    df = pd.DataFrame(rows)
    total = len(df)

    # 3) exclusions + validation + output (shared code)
    if not args.exclusions and os.path.exists("exclusions.xlsx"):
        args.exclusions = "exclusions.xlsx"
        log.info("Using exclusions.xlsx found in the current folder")
    if args.exclusions:
        df, excluded = apply_exclusions(df, load_exclusions(args.exclusions), args.match_apex)
    else:
        excluded = df.iloc[0:0].copy()
        log.warning("No exclusions applied")
    valid = check_all_urls(df, args.workers, args.timeout, args.follow_redirects, args.curl_crosscheck)
    if args.only_200:
        valid = valid[valid["HTTP Status"] == 200].copy()
    final = build_final_dataset(valid)
    try:
        write_excel(args.output, final, excluded, total)
    except PermissionError:
        sys.exit(f"Cannot write {args.output} - close it in Excel and run again.")

    print("\n==== SUMMARY ====")
    print(f"Admin-page rows from API : {total}")
    print(f"Removed by exclusions    : {len(excluded)}")
    n200 = int((final["HTTP Status"] == 200).sum())
    print(f"Final rows (all sites)   : {len(final)}  (unique hosts: {final['Domain name'].nunique()})")
    print(f"  HTTP 200               : {n200}")
    print(f"  Not 200                : {len(final) - n200}")
    print("  Status breakdown       :", {k: int(v) for k, v in final['HTTP Status'].astype(str).value_counts().head(8).items()})
    print(f"Rows without custom_tags : {int((final['custom_tags'] == '').sum())}")
    print(f"Output file              : {args.output}")


if __name__ == "__main__":
    main()
