#!/usr/bin/env python3
"""
Admin Pages KPI from the Recorded Future dashboard CSV export
=============================================================
Input CSV (Dashboards > Attack surface > Inventory > Admin pages > Export) with columns:
  host, domain, ip, port, protocol, page_name, target, reverse_dns_host, reverse_dns_domain,
  asn, asn_owner, seen, seen_iso            (an optional 'custom_tags' column is also used if present)

Stages (all independent):
  1. LOAD        load_admin_csv()        - CSV -> standard columns
  2. EXCLUDE     load_exclusions()/apply_exclusions() - Excel: 'Domain name' | 'Open Port number'
  3. VALIDATE    validate_http_200()     - requests (+ optional cURL cross-check), only HTTP 200 kept
  4. TAGS        (optional)              - custom_tags from --tags-file (Excel) or --enrich-tags (API)
  5. OUTPUT      Excel with Final Dataset + audit sheets

Usage:
  python rf_admin_pages_csv_kpi.py --input admin_pages.csv --exclusions admin_pages_exclusions.xlsx
  python rf_admin_pages_csv_kpi.py --input admin_pages.csv --exclusions ex.xlsx --tags-file tags.xlsx
  RF_API_KEY=xxx python rf_admin_pages_csv_kpi.py --input admin_pages.csv --exclusions ex.xlsx --enrich-tags
  python rf_admin_pages_csv_kpi.py --input admin_pages.csv --exclusions ex.xlsx --limit 20   # quick trial
"""
import argparse
import logging
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from urllib.parse import urlparse

import pandas as pd
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
log = logging.getLogger("admin_pages_kpi")

EXCL_DOMAIN_COL = "Domain name"
EXCL_PORT_COL = "Open Port number"
FINAL_COLUMNS = ["custom_tags", "Domain name", "Target URL", "Webpage name",
                 "IP Address", "Last seen", "Open Port number"]   # drop the last one if not wanted


# ----------------------------------------------------------------------------- helpers
def norm_domain(value):
    v = str(value or "").strip().lower()
    v = re.sub(r"^[a-z]+://", "", v)
    return v.split("/")[0].split(":")[0].strip(".")


def norm_port(value):
    """int port, or None for blank / '*' / 'all' (= every port)."""
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return None
    s = str(value).strip().lower()
    if s in ("", "*", "all", "any", "nan", "none"):
        return None
    try:
        return int(float(s))
    except ValueError:
        return None


def clean(v):
    return "" if v is None or (isinstance(v, float) and pd.isna(v)) else str(v).strip()


# ----------------------------------------------------------------------------- 1. LOAD
def build_target_url(protocol, host, port, target):
    """`target` may be a full URL, a path (/admin/login) or empty."""
    target = clean(target)
    if re.match(r"^[a-z][a-z0-9+.-]*://", target, re.I):
        return target
    scheme = (clean(protocol).lower() or ("https" if port in (443, 8443) else "http"))
    if scheme not in ("http", "https"):          # e.g. 'tcp' / 'ssl' in some exports
        scheme = "https" if port in (443, 8443, 4443, 9443) else "http"
    default = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    netloc = host if (port is None or default) else f"{host}:{port}"
    path = target if target.startswith("/") else ("/" + target if target else "/")
    return f"{scheme}://{netloc}{path}"


def load_admin_csv(path, limit=None):
    df = pd.read_csv(path, dtype=str, encoding="utf-8-sig", keep_default_na=False)
    df.columns = [c.strip().lower() for c in df.columns]
    need = {"host", "port", "target"}
    if need - set(df.columns):
        raise ValueError(f"CSV is missing required column(s): {need - set(df.columns)}. Found: {list(df.columns)}")
    if limit:
        df = df.head(limit)
    rows = []
    for _, r in df.iterrows():
        host = norm_domain(r.get("host"))
        port = norm_port(r.get("port"))
        rows.append({
            "custom_tags": clean(r.get("custom_tags")),
            "Domain name": host,
            "Apex domain": norm_domain(r.get("domain")),
            "Target URL": build_target_url(r.get("protocol"), host, port, r.get("target")),
            "Webpage name": clean(r.get("page_name")),
            "IP Address": clean(r.get("ip")),
            "Last seen": clean(r.get("seen_iso")) or clean(r.get("seen")),
            "Open Port number": port,
            "ASN": clean(r.get("asn")),
            "ASN owner": clean(r.get("asn_owner")),
        })
    out = pd.DataFrame(rows)
    out = out[out["Domain name"] != ""]
    log.info("Loaded %d rows from %s", len(out), path)
    return out


# ----------------------------------------------------------------------------- 2. EXCLUDE
def load_exclusions(path):
    """Blank/'*' port = every port. '*.example.com' = whole subdomain tree."""
    df = pd.read_excel(path, dtype=str)
    df.columns = [c.strip() for c in df.columns]
    missing = {EXCL_DOMAIN_COL, EXCL_PORT_COL} - set(df.columns)
    if missing:
        raise ValueError(f"Exclusion sheet is missing column(s): {missing}")
    rules = []
    for _, r in df.iterrows():
        raw = clean(r[EXCL_DOMAIN_COL])
        d = ("*." + norm_domain(raw[2:])) if raw.startswith("*.") else norm_domain(raw)
        if d:
            rules.append((d, norm_port(r[EXCL_PORT_COL])))
    log.info("Loaded %d exclusion rules from %s", len(rules), path)
    return rules


def is_excluded(domain, port, rules, apex=None):
    names = {domain} | ({apex} if apex else set())
    for d, p in rules:
        for n in names:
            if n == d or (d.startswith("*.") and (n == d[2:] or n.endswith(d[1:]))):
                if p is None or p == port:
                    return True
    return False


def apply_exclusions(df, rules, match_apex=False):
    mask = df.apply(lambda r: is_excluded(r["Domain name"], r["Open Port number"], rules,
                                          r["Apex domain"] if match_apex else None), axis=1)
    return df[~mask].copy(), df[mask].copy()


# ----------------------------------------------------------------------------- 3. VALIDATE
def validate_http_200(url, timeout=10, follow_redirects=False, verify_tls=False):
    """(is_200, status_or_error) using requests."""
    try:
        r = requests.get(url, timeout=timeout, allow_redirects=follow_redirects, verify=verify_tls,
                         headers={"User-Agent": "Mozilla/5.0 (CyberHygiene-KPI-Validator)"}, stream=True)
        r.close()
        return r.status_code == 200, r.status_code
    except requests.RequestException as exc:
        return False, type(exc).__name__


def curl_status(url, timeout=10):
    """Same check using the cURL binary (-k ignore TLS errors; redirects not followed)."""
    try:
        out = subprocess.run(["curl", "-k", "-s", "-o", os.devnull, "-w", "%{http_code}",
                              "--max-time", str(timeout), url],
                             capture_output=True, text=True, timeout=timeout + 5)
        return int(out.stdout.strip() or 0)
    except (OSError, ValueError, subprocess.SubprocessError):
        return 0


def validate_dataframe(df, workers=30, timeout=10, follow_redirects=False, curl_crosscheck=False):
    urls = list(df["Target URL"].unique())
    results, done = {}, 0

    def check(u):
        ok, status = validate_http_200(u, timeout, follow_redirects)
        if not ok and curl_crosscheck and curl_status(u, timeout) == 200:
            return True, 200
        return ok, status

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(check, u): u for u in urls}
        for f in as_completed(futs):
            results[futs[f]] = f.result()
            done += 1
            if done % 50 == 0 or done == len(urls):
                log.info("Validated %d/%d URLs", done, len(urls))
    df = df.copy()
    df["HTTP Status"] = df["Target URL"].map(lambda u: results[u][1])
    ok_mask = df["Target URL"].map(lambda u: results[u][0])
    return df[ok_mask].copy(), df[~ok_mask].copy()


# ----------------------------------------------------------------------------- 4. TAGS (optional)
def tags_from_file(df, path):
    """Excel/CSV with columns: 'Domain name' | 'custom_tags'  (one row per host; repeat host for >1 tag)."""
    t = pd.read_csv(path, dtype=str) if path.lower().endswith(".csv") else pd.read_excel(path, dtype=str)
    t.columns = [c.strip() for c in t.columns]
    if not {EXCL_DOMAIN_COL, "custom_tags"} <= set(t.columns):
        raise ValueError("Tags file needs columns: 'Domain name' and 'custom_tags'")
    t["_k"] = t[EXCL_DOMAIN_COL].map(norm_domain)
    m = t.groupby("_k")["custom_tags"].apply(lambda s: ", ".join(sorted({x.strip() for x in s.dropna() if x.strip()})))
    df = df.copy()
    fill = df["Domain name"].map(m).fillna("")
    df["custom_tags"] = df["custom_tags"].where(df["custom_tags"] != "", fill)
    return df


def tags_from_api(df, api_key, project_id=None, workers=8):
    """GET /v2/projects/{id}/assets/{host}?additional_fields=custom_tags  (ASI Project API)."""
    base = os.getenv("RF_BASE_URL", "https://api.securitytrails.com/v2")
    s = requests.Session()
    s.headers.update({"apikey": api_key, "Accept": "application/json"})
    if not project_id:
        pr = s.get(f"{base}/projects", timeout=60)
        pr.raise_for_status()
        j = pr.json()
        lst = j if isinstance(j, list) else next((v for v in j.values() if isinstance(v, list)), [])
        project_id = str(lst[0].get("id") or lst[0].get("project_id"))
        log.info("Using project %s", project_id)

    def fetch(host):
        for attempt in range(1, 5):
            try:
                r = s.get(f"{base}/projects/{project_id}/assets/{host}",
                          params={"additional_fields": "custom_tags"}, timeout=60)
                if r.status_code in (429, 500, 502, 503, 504):
                    time.sleep(2 ** attempt)
                    continue
                if r.status_code == 404:
                    return host, ""
                r.raise_for_status()
                tags = r.json().get("custom_tags") or []
                return host, ", ".join(t.get("name", str(t)) if isinstance(t, dict) else str(t) for t in tags)
            except requests.RequestException as exc:
                log.warning("Tag lookup failed for %s: %s", host, exc)
                time.sleep(2 ** attempt)
        return host, ""

    hosts = sorted(set(df["Domain name"]))
    log.info("Fetching custom_tags for %d hosts", len(hosts))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        tagmap = dict(ex.map(fetch, hosts))
    df = df.copy()
    df["custom_tags"] = df["custom_tags"].where(df["custom_tags"] != "", df["Domain name"].map(tagmap).fillna(""))
    return df


# ----------------------------------------------------------------------------- 5. OUTPUT
def build_final_dataset(df):
    df = df.drop_duplicates(subset=["Domain name", "Target URL", "IP Address"])
    return df[FINAL_COLUMNS].sort_values(["Domain name", "Target URL"]).reset_index(drop=True)


def write_excel(path, final, excluded, failed, total):
    with pd.ExcelWriter(path, engine="openpyxl") as xw:
        final.to_excel(xw, sheet_name="Final Dataset", index=False)
        excluded.to_excel(xw, sheet_name="Excluded (audit)", index=False)
        failed.to_excel(xw, sheet_name="Non-200 (audit)", index=False)
        pd.DataFrame({
            "Metric": ["Rows in CSV", "Removed by exclusions", "Failed HTTP 200",
                       "Final rows", "Unique final hosts", "Final rows without custom_tags"],
            "Count": [total, len(excluded), len(failed), len(final),
                      final["Domain name"].nunique(), int((final["custom_tags"] == "").sum())],
        }).to_excel(xw, sheet_name="Summary", index=False)
        for ws in xw.book.worksheets:
            for col in ws.columns:
                ws.column_dimensions[col[0].column_letter].width = min(
                    60, max(len(str(c.value or "")) for c in col) + 2)


def main():
    ap = argparse.ArgumentParser(description="Admin Pages KPI from Recorded Future CSV export")
    ap.add_argument("--input", default="admin_pages.csv", help="CSV exported from Dashboards > Attack surface > Inventory > Admin pages (default: admin_pages.csv)")
    ap.add_argument("--exclusions", help="Excel with 'Domain name' and 'Open Port number' (default: exclusions.xlsx if it exists in this folder; otherwise nothing is excluded)")
    ap.add_argument("--match-apex", action="store_true", help="Exclusion rules also match the CSV 'domain' (apex) column")
    ap.add_argument("--tags-file", help="Excel/CSV mapping 'Domain name' -> 'custom_tags'")
    ap.add_argument("--enrich-tags", action="store_true", help="Fetch custom_tags via API (needs RF_API_KEY)")
    ap.add_argument("--project-id", default=os.getenv("RF_PROJECT_ID"))
    ap.add_argument("--output", default=f"admin_pages_kpi_{datetime.now():%Y%m%d}.xlsx")
    ap.add_argument("--workers", type=int, default=30)
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--follow-redirects", action="store_true")
    ap.add_argument("--curl-crosscheck", action="store_true", help="Re-test non-200s with cURL before dropping")
    ap.add_argument("--limit", type=int, help="Trial run on first N rows")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    if not os.path.exists(args.input):
        sys.exit(f"Input file not found: {args.input}\nRun this from the folder that contains the CSV, or pass --input <file>.")
    if not args.exclusions and os.path.exists("exclusions.xlsx"):
        args.exclusions = "exclusions.xlsx"
        log.info("Using exclusions.xlsx found in the current folder")

    df = load_admin_csv(args.input, args.limit)
    total = len(df)

    if args.exclusions:
        df, excluded = apply_exclusions(df, load_exclusions(args.exclusions), args.match_apex)
        log.info("Excluded %d rows, %d remain", len(excluded), len(df))
    else:
        excluded = df.iloc[0:0].copy()
        log.warning("No --exclusions given: nothing excluded")

    valid, failed = validate_dataframe(df, args.workers, args.timeout, args.follow_redirects, args.curl_crosscheck)
    log.info("HTTP 200: %d rows kept, %d dropped", len(valid), len(failed))

    if args.tags_file:
        valid = tags_from_file(valid, args.tags_file)
    if args.enrich_tags:
        key = os.getenv("RF_API_KEY")
        if not key:
            sys.exit("--enrich-tags needs the RF_API_KEY environment variable.")
        valid = tags_from_api(valid, key, args.project_id)
    if (valid["custom_tags"] == "").all():
        log.warning("custom_tags is empty for every row - the CSV export has no tags. "
                    "Use --tags-file or --enrich-tags (or add a custom_tags column to the CSV).")

    final = build_final_dataset(valid)
    try:
        write_excel(args.output, final, excluded, failed, total)
    except PermissionError:
        sys.exit(f"Cannot write {args.output} - is it open in Excel? Close it and run again.")
    log.info("Done: csv=%d excluded=%d non200=%d final=%d -> %s",
             total, len(excluded), len(failed), len(final), args.output)
    print("\n==== SUMMARY ====")
    print(f"Rows in CSV           : {total}")
    print(f"Removed by exclusions : {len(excluded)}")
    print(f"Failed HTTP 200       : {len(failed)}")
    print(f"Final rows            : {len(final)}  (unique hosts: {final['Domain name'].nunique()})")
    if len(failed):
        print("Top non-200 reasons   :", {k: int(v) for k, v in failed['HTTP Status'].astype(str).value_counts().head(5).items()})
    print(f"Output file           : {args.output}")


if __name__ == "__main__":
    main()
