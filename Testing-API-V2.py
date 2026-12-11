#!/usr/bin/env python3
"""
testapi.py - Admin Pages KPI straight from the Recorded Future ASI API (no CSV input)
=====================================================================================
ONE self-contained file. Needs:  pip install requests pandas openpyxl

Credentials (either way):
  .env file in this folder:   RF_API_KEY=...   RF_PROJECT_ID=...
  or in cmd:                  set RF_API_KEY=...   &   set RF_PROJECT_ID=...

What it does, in order
  1. PRE-CHECKS   key accepted? project readable? admin-page signatures found?   (stops with a clear message if not)
  2. RETRIEVAL    pulls every asset carrying an Admin-page exposure from the API: custom_tags, port, IP, last seen, URL, title
  3. EXCLUSIONS   Excel sheet (headers: 'Domain name' | 'Open Port number') - kept separate from the API code
  4. HTTP CHECK   requests (optional cURL cross-check) -> status code for EVERY site
  5. OUTPUT       Excel: Final Dataset (all sites + status), HTTP 200 only, Excluded (audit), Summary, Status breakdown

Usage
  python testapi.py --check-only                       # connectivity / credential / data-format test, then exit
  python testapi.py --check-only --raw testapi_raw.json
  python testapi.py --limit-assets 5 --output trial.xlsx
  python testapi.py --exclusions exclusions.xlsx --output admin_pages_kpi.xlsx      # full run
  Options: --only-200  --match-apex  --follow-redirects  --curl-crosscheck  --signature-ids a,b  --keywords admin,...
"""
import argparse
import json
import logging
import os
import re
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from urllib.parse import urlparse

try:
    import pandas as pd
    import requests
    import urllib3
except ImportError as exc:
    sys.exit(f"Missing package ({exc.name}). Run:  python -m pip install requests pandas openpyxl")

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
log = logging.getLogger("testapi")


# =====================================================================================
# CONFIG
# =====================================================================================
def load_dotenv(path=".env"):
    """Tiny .env reader (no extra package). KEY=value lines; real environment variables win."""
    if not os.path.exists(path):
        return False
    with open(path, encoding="utf-8-sig") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.replace("export ", "").strip(), v.strip().strip('"').strip("'"))
    return True


load_dotenv()
BASE_URL = os.getenv("RF_BASE_URL", "https://api.securitytrails.com/v2")
# A signature counts as an "Admin page" signature if its id/name/description contains one of these words
ADMIN_KEYWORDS = [k.strip().lower() for k in
                  os.getenv("RF_ADMIN_KEYWORDS", "admin,control panel,management console").split(",") if k.strip()]
# Keys searched inside an exposure's `details` for the page URL / page title. If --check-only shows
# "none found", look at testapi_raw.json and add the real key names here (the ONLY mapping to adjust).
URL_KEYS = ["url", "target_url", "uri", "page_url", "admin_url", "location", "path", "target"]
TITLE_KEYS = ["page_name", "title", "page_title", "admin_page", "application", "product"]

EXCL_DOMAIN_COL = "Domain name"
EXCL_PORT_COL = "Open Port number"
HTTPS_PORTS = {443, 8443, 4443, 9443, 10443}
FINAL_COLUMNS = ["custom_tags", "Domain name", "Target URL", "Webpage name", "IP Address",
                 "Last seen", "Open Port number", "HTTP Status", "Status Category"]


# =====================================================================================
# SMALL HELPERS
# =====================================================================================
def clean(v):
    return "" if v is None or (isinstance(v, float) and pd.isna(v)) else str(v).strip()


def norm_domain(value):
    v = clean(value).lower()
    v = re.sub(r"^[a-z]+://", "", v)
    return v.split("/")[0].split(":")[0].strip(".")


def norm_port(value):
    """int port, or None for blank / '*' / 'all' (= every port)."""
    s = clean(value).lower()
    if s in ("", "*", "all", "any", "nan", "none"):
        return None
    try:
        return int(float(s))
    except ValueError:
        return None


def mask(key):
    return key[:4] + "*" * (len(key) - 8) + key[-4:] if len(key) > 8 else "*" * len(key)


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
    """First non-empty scalar under any of `keys` (priority order) anywhere in obj."""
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


def explain_exception(exc):
    text = str(exc)
    if "CERTIFICATE_VERIFY_FAILED" in text or isinstance(exc, requests.exceptions.SSLError):
        return ("SSL certificate error - the corporate proxy probably inspects HTTPS. Ask IT for the corporate root CA (.pem) "
                "and run:  set REQUESTS_CA_BUNDLE=C:\\path\\corp_ca.pem")
    if isinstance(exc, requests.exceptions.ProxyError):
        return "Proxy error - set HTTPS_PROXY / HTTP_PROXY (ask IT for the address) or request firewall access."
    if isinstance(exc, (requests.exceptions.ConnectTimeout, requests.exceptions.ReadTimeout)):
        return "Timed out - a firewall may be dropping traffic to the API host."
    if isinstance(exc, requests.exceptions.ConnectionError):
        return "Could not connect - DNS/firewall is blocking the API host (allow api.securitytrails.com or use the approved proxy)."
    return f"{type(exc).__name__}: {text}"


# =====================================================================================
# 1. API CLIENT  (retrieval only - no business rules)
# =====================================================================================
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
                    sys.exit(f"[FAIL] HTTP {r.status_code}: the API key was rejected, expired, or has no access to this project. "
                             "Check .env for stray characters / ask the admin to confirm access.")
                if r.status_code == 404:
                    sys.exit(f"[FAIL] HTTP 404 on {path}: check RF_PROJECT_ID.")
                r.raise_for_status()
                return r.json()
            except requests.RequestException as exc:
                if attempt == self.retries or isinstance(exc, (requests.exceptions.SSLError, requests.exceptions.ProxyError)):
                    raise
                log.warning("Request error (%s) - retry %d/%d", type(exc).__name__, attempt, self.retries)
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


ENRICHMENTS = ["custom_tags", "open_tcp_ports", "exposures", "exposure_instance_details"]


# =====================================================================================
# 2. PRE-CHECKS (what the old Testapi did)
# =====================================================================================
def find_admin_signatures(client, project_id, keywords):
    found = {}
    for kw in keywords:
        for item in client.exposure_signatures(project_id, query=kw):
            sig = item.get("signature", item) if isinstance(item, dict) else {}
            sid = clean(sig.get("id") or sig.get("signature_id"))
            if not sid:
                continue
            blob = f"{sid} {sig.get('name', '')} {sig.get('description', '')}".lower()
            if any(k in blob for k in keywords):
                found[sid] = {"name": clean(sig.get("name")) or sid,
                              "assets": item.get("affected_assets") or item.get("asset_count") or item.get("count") or ""}
    return found


def preflight(client, key, project_id, keywords, forced_ids=None):
    """Prints PASS lines, exits with a helpful message at the first problem. Returns (project_id, signatures)."""
    print("=== Pre-checks ===")
    print(f"[PASS] RF_API_KEY loaded ({mask(key)})")
    host = urlparse(BASE_URL).hostname
    try:
        print(f"[PASS] DNS {host} -> {socket.gethostbyname(host)}")
    except OSError as exc:
        print(f"[WARN] DNS lookup failed ({exc}) - continuing, a proxy may handle it")
    try:
        projects = client.projects()
    except requests.RequestException as exc:
        sys.exit("[FAIL] Cannot reach the API: " + explain_exception(exc))
    print(f"[PASS] API key accepted ({len(projects)} project(s) visible)")
    ids = [str(p.get("id") or p.get("project_id")) for p in projects]
    if not project_id:
        if len(ids) == 1:
            project_id = ids[0]
            print(f"[PASS] Project auto-detected: {project_id}")
        else:
            for p in projects:
                print("        ", p.get("id") or p.get("project_id"), "-", p.get("name"))
            sys.exit("[FAIL] Several/no projects visible - set RF_PROJECT_ID in .env to one of the IDs above.")
    elif ids and project_id not in ids:
        print(f"[WARN] Project {project_id} is not in the key's project list - will try it anyway")
    else:
        print(f"[PASS] Project ID {project_id}")
    if forced_ids:
        sigs = {s: {"name": s, "assets": ""} for s in forced_ids}
    else:
        try:
            sigs = find_admin_signatures(client, project_id, keywords)
        except requests.RequestException as exc:
            sys.exit("[FAIL] Reading project exposures: " + explain_exception(exc))
    if not sigs:
        sys.exit(f"[FAIL] No admin-page signatures matched {keywords}. Try --keywords with other words, or --signature-ids.")
    print(f"[PASS] {len(sigs)} admin-page signature(s):")
    for sid, m in sigs.items():
        print(f"         {sid:45.45s} {m['name']}  (assets: {m['assets']})")
    print()
    return project_id, sigs


def sample_check(client, project_id, sigs, n, raw_path):
    """--check-only: fetch a few assets and report whether every needed field is present."""
    print("=== Sample data check ===")
    assets = []
    for a in client.search_assets(project_id, sigs, ENRICHMENTS, limit=max(1, n)):
        assets.append(a)
        if len(assets) >= n:
            break
    print(f"[{'PASS' if assets else 'WARN'}] {len(assets)} sample asset(s) returned")
    with open(raw_path, "w", encoding="utf-8") as fh:
        json.dump(assets, fh, indent=2, default=str)
    print(f"[INFO] Raw sample saved to {raw_path} (mask hostnames before sharing it)")
    hits = dict(tags=0, ip=0, seen=0, url=0, title=0)
    for a in assets:
        hits["tags"] += bool(a.get("custom_tags"))
        for sip in a.get("scanned_ips") or []:
            hits["ip"] += bool(sip.get("ip"))
            for p in sip.get("open_ports") or []:
                hits["seen"] += sum(bool(i.get("seen_at")) for i in p.get("instances") or [])
        print(f"   asset {a.get('name') or a.get('id')}  tags={a.get('custom_tags')}")
        for e in a.get("exposures") or []:
            if str(e.get("id")) in sigs:
                ctx = {"details": e.get("details"), "instances": e.get("instances")}
                u, t = deep_find(ctx, URL_KEYS), deep_find(ctx, TITLE_KEYS)
                hits["url"] += bool(u)
                hits["title"] += bool(t)
                print(f"      signature={e.get('id')} ports={[i.get('port_number') for i in e.get('instances') or []]} url='{u}' title='{t}'")
    for label, k, note in [("custom_tags", "tags", "no tags on the sampled assets (may be genuinely untagged)"),
                           ("IP address", "ip", "none found"),
                           ("Last seen", "seen", "none found - asset last_scanned_at will be used"),
                           ("Page URL", "url", "none found - URL will be built as scheme://host:port/ (adjust URL_KEYS using the raw JSON)"),
                           ("Page title", "title", "none found - signature name will be used (adjust TITLE_KEYS)")]:
        print(f"[{'PASS' if hits[k] else 'WARN'}] {label}: {hits[k]} found" + ("" if hits[k] else " - " + note))
    print("\nCheck complete. If nothing says FAIL you can run the full report.")


# =====================================================================================
# 3. SHAPING API DATA -> ROWS
# =====================================================================================
def build_target_url(host, port, target):
    """`target` may be a full URL, a path, a 'host:port[/path]' string, or empty."""
    target = clean(target)
    if re.match(r"^[a-z][a-z0-9+.-]*://", target, re.I):
        return target
    if not target.startswith("/"):
        m = re.match(r"^[\w.\-\[\]]+(:\d+)?(/.*)?$", target)
        target = (m.group(2) or "") if m else ("/" + target if target else "")
    scheme = "https" if (port in HTTPS_PORTS or port is None) else "http"
    default = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    netloc = host if (port is None or default) else f"{host}:{port}"
    return f"{scheme}://{netloc}{target or '/'}"


def port_index(asset):
    """port -> (ip, seen_at) from scanned_ips[].open_ports[].instances[] (latest scan wins)."""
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
            ip, seen = pidx.get(inst.get("port_number"), ("", ""))
            rows.append({
                "custom_tags": tags,
                "Domain name": host,
                "Apex domain": norm_domain(asset.get("apex_domain")),
                "Target URL": build_target_url(host, port, deep_find(ctx, URL_KEYS)),
                "Webpage name": deep_find(ctx, TITLE_KEYS) or sig_names.get(str(exp.get("id")), ""),
                "IP Address": ip or ", ".join(asset_ips(asset)),
                "Last seen": seen or clean(asset.get("last_scanned_at")),
                "Open Port number": port,
            })
    return rows


# =====================================================================================
# 4. EXCLUSIONS (Excel driven, independent of the API code)
# =====================================================================================
def load_exclusions(path):
    """Blank / '*' port = every port. '*.example.com' = whole subdomain tree."""
    df = pd.read_excel(path, dtype=str)
    df.columns = [c.strip() for c in df.columns]
    missing = {EXCL_DOMAIN_COL, EXCL_PORT_COL} - set(df.columns)
    if missing:
        sys.exit(f"Exclusion sheet is missing column(s): {missing}. Headers must be '{EXCL_DOMAIN_COL}' and '{EXCL_PORT_COL}'.")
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
    mask_ = df.apply(lambda r: is_excluded(r["Domain name"], r["Open Port number"], rules,
                                           r["Apex domain"] if match_apex else None), axis=1)
    return df[~mask_].copy(), df[mask_].copy()


# =====================================================================================
# 5. HTTP VALIDATION (requests, optional cURL cross-check) - status for EVERY site
# =====================================================================================
def validate_http_200(url, timeout=10, follow_redirects=False, verify_tls=False):
    """(is_200, status_code_or_error_name) using the requests library."""
    try:
        r = requests.get(url, timeout=timeout, allow_redirects=follow_redirects, verify=verify_tls,
                         headers={"User-Agent": "Mozilla/5.0 (CyberHygiene-KPI-Validator)"}, stream=True)
        r.close()
        return r.status_code == 200, r.status_code
    except requests.RequestException as exc:
        return False, type(exc).__name__


def curl_status(url, timeout=10):
    """Same check via the cURL binary (-k ignore TLS errors, no redirects followed)."""
    try:
        out = subprocess.run(["curl", "-k", "-s", "-o", os.devnull, "-w", "%{http_code}", "--max-time", str(timeout), url],
                             capture_output=True, text=True, timeout=timeout + 5)
        return int(out.stdout.strip() or 0)
    except (OSError, ValueError, subprocess.SubprocessError):
        return 0


def status_category(status):
    if status == 200:
        return "Live (200)"
    if isinstance(status, int):
        if 200 <= status < 300:
            return "Success (other 2xx)"
        if 300 <= status < 400:
            return "Redirect (3xx)"
        if status in (401, 403):
            return "Access restricted (401/403)"
        if 400 <= status < 500:
            return "Client error (4xx)"
        if status >= 500:
            return "Server error (5xx)"
    return f"Unreachable ({status})"


def check_all_urls(df, workers=30, timeout=10, follow_redirects=False, curl_crosscheck=False):
    urls = list(df["Target URL"].unique())
    results, done = {}, 0

    def check(u):
        ok, status = validate_http_200(u, timeout, follow_redirects)
        if not ok and curl_crosscheck and curl_status(u, timeout) == 200:
            return 200
        return status

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(check, u): u for u in urls}
        for f in as_completed(futs):
            results[futs[f]] = f.result()
            done += 1
            if done % 50 == 0 or done == len(urls):
                log.info("Checked %d/%d URLs", done, len(urls))
    df = df.copy()
    df["HTTP Status"] = pd.Series([results[u] for u in df["Target URL"]], index=df.index, dtype=object)
    df["Status Category"] = df["HTTP Status"].map(status_category)
    return df


# =====================================================================================
# 6. OUTPUT
# =====================================================================================
def build_final_dataset(df):
    df = df.drop_duplicates(subset=["Domain name", "Target URL", "IP Address"])
    return df[FINAL_COLUMNS].sort_values(["Domain name", "Target URL"]).reset_index(drop=True)


def _excel_safe_value(value):
    """Convert pandas/numpy scalar values to values openpyxl can store safely."""
    if value is None:
        return None
    try:
        missing = pd.isna(value)
        if bool(missing):
            return None
    except (TypeError, ValueError):
        pass

    if isinstance(value, pd.Timestamp):
        return value.to_pydatetime()

    # Convert numpy scalar values (e.g. numpy.int64 / numpy.bool_) to Python scalars.
    if hasattr(value, "item") and callable(value.item):
        try:
            value = value.item()
        except (TypeError, ValueError):
            pass
    return value


def _write_dataframe_to_sheet(ws, frame):
    """Write a DataFrame directly to an openpyxl worksheet (no pandas ExcelWriter)."""
    from openpyxl.styles import Font, PatternFill
    from openpyxl.utils import get_column_letter

    # Header row
    for col_num, column_name in enumerate(frame.columns, start=1):
        cell = ws.cell(row=1, column=col_num, value=str(column_name))
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill(fill_type="solid", fgColor="1F4E78")

    # Data rows
    for row_num, row in enumerate(frame.itertuples(index=False, name=None), start=2):
        for col_num, value in enumerate(row, start=1):
            value = _excel_safe_value(value)
            cell = ws.cell(row=row_num, column=col_num, value=value)
            # Treat API-sourced text literally; do not allow strings beginning with '='
            # to become spreadsheet formulas.
            if isinstance(value, str):
                cell.data_type = "s"

    # Readability and navigation
    ws.freeze_panes = "A2"
    if ws.max_row >= 1 and ws.max_column >= 1:
        ws.auto_filter.ref = ws.dimensions

    for col_num in range(1, ws.max_column + 1):
        values = [ws.cell(row=r, column=col_num).value for r in range(1, ws.max_row + 1)]
        max_length = max((len(str(v)) for v in values if v is not None), default=10)
        ws.column_dimensions[get_column_letter(col_num)].width = min(60, max(12, max_length + 2))


def write_excel(path, final, excluded, total):
    """Create the report directly with openpyxl, bypassing pandas.ExcelWriter."""
    from openpyxl import Workbook

    live = final[final["HTTP Status"] == 200].copy()
    summary = pd.DataFrame({
        "Metric": ["Source rows (API)", "Removed by exclusions", "Final rows (all sites)", "  of which HTTP 200",
                   "  of which not 200", "Unique hosts (all)", "Unique hosts (HTTP 200)", "Final rows without custom_tags"],
        "Count": [total, len(excluded), len(final), len(live), len(final) - len(live), final["Domain name"].nunique(),
                  live["Domain name"].nunique(), int((final["custom_tags"] == "").sum())],
    })
    status_breakdown = (final["HTTP Status"].astype(str).value_counts()
                        .rename_axis("HTTP Status").reset_index(name="Rows"))

    workbook = Workbook()
    sheets = [
        ("Final Dataset", final),
        ("HTTP 200 only", live),
        ("Excluded (audit)", excluded),
        ("Summary", summary),
        ("Status breakdown", status_breakdown),
    ]

    for index, (sheet_name, frame) in enumerate(sheets):
        worksheet = workbook.active if index == 0 else workbook.create_sheet()
        worksheet.title = sheet_name
        _write_dataframe_to_sheet(worksheet, frame)

    workbook.save(str(path))


# =====================================================================================
# MAIN
# =====================================================================================
def main():
    ap = argparse.ArgumentParser(description="Admin Pages KPI from the Recorded Future ASI API (no CSV input)")
    ap.add_argument("--project-id", default=os.getenv("RF_PROJECT_ID"), help="or RF_PROJECT_ID in .env")
    ap.add_argument("--exclusions", help="Excel: 'Domain name' | 'Open Port number' (default: exclusions.xlsx if present)")
    ap.add_argument("--match-apex", action="store_true", help="exclusion rules also match the apex domain")
    ap.add_argument("--keywords", help="comma list of words identifying admin-page signatures")
    ap.add_argument("--signature-ids", help="comma list of signature IDs (skips keyword discovery)")
    ap.add_argument("--check-only", action="store_true", help="run pre-checks + sample data check, then exit")
    ap.add_argument("--samples", type=int, default=3, help="sample assets for --check-only (default 3)")
    ap.add_argument("--raw", default="testapi_raw.json", help="raw sample JSON path for --check-only")
    ap.add_argument("--limit-assets", type=int, help="trial run: only N assets")
    ap.add_argument("--output", default=f"admin_pages_kpi_{datetime.now():%Y%m%d}.xlsx")
    ap.add_argument("--workers", type=int, default=30)
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--follow-redirects", action="store_true", help="status after redirects (default: strict, no redirects)")
    ap.add_argument("--curl-crosscheck", action="store_true", help="re-test non-200s with cURL before recording them")
    ap.add_argument("--only-200", action="store_true", help="Final Dataset keeps only HTTP 200 sites")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    key = os.getenv("RF_API_KEY", "").strip()
    if not key:
        sys.exit("[FAIL] RF_API_KEY not set. Put RF_API_KEY=... in a .env file next to this script, or run: set RF_API_KEY=...")
    keywords = [k.strip().lower() for k in args.keywords.split(",")] if args.keywords else ADMIN_KEYWORDS
    forced = [s.strip() for s in args.signature_ids.split(",") if s.strip()] if args.signature_ids else None

    client = ASIClient(key)
    project_id, sigs = preflight(client, key, (args.project_id or "").strip(), keywords, forced)
    admin_ids = set(sigs)
    sig_names = {k: v["name"] for k, v in sigs.items()}

    if args.check_only:
        try:
            sample_check(client, project_id, admin_ids, args.samples, args.raw)
        except requests.RequestException as exc:
            sys.exit("[FAIL] Asset search: " + explain_exception(exc))
        return

    # ---- retrieval
    rows, n = [], 0
    try:
        for asset in client.search_assets(project_id, admin_ids, ENRICHMENTS):
            n += 1
            rows.extend(asset_to_rows(asset, admin_ids, sig_names))
            if args.limit_assets and n >= args.limit_assets:
                break
    except requests.RequestException as exc:
        sys.exit("[FAIL] Asset search: " + explain_exception(exc))
    log.info("%d assets fetched from the API -> %d admin-page rows", n, len(rows))
    if not rows:
        sys.exit("No admin-page rows returned. Run with --check-only and review the raw JSON / signatures.")
    df = pd.DataFrame(rows)
    total = len(df)

    # ---- exclusions
    if not args.exclusions and os.path.exists("exclusions.xlsx"):
        args.exclusions = "exclusions.xlsx"
        log.info("Using exclusions.xlsx found in the current folder")
    if args.exclusions:
        df, excluded = apply_exclusions(df, load_exclusions(args.exclusions), args.match_apex)
        log.info("Excluded %d rows, %d remain", len(excluded), len(df))
    else:
        excluded = df.iloc[0:0].copy()
        log.warning("No exclusion sheet supplied - nothing excluded")

    # ---- HTTP status for every remaining site
    checked = check_all_urls(df, args.workers, args.timeout, args.follow_redirects, args.curl_crosscheck)
    if args.only_200:
        checked = checked[checked["HTTP Status"] == 200].copy()
    final = build_final_dataset(checked)

    try:
        write_excel(args.output, final, excluded, total)
    except PermissionError:
        sys.exit(f"Cannot write {args.output} - is it open in Excel? Close it and run again.")

    n200 = int((final["HTTP Status"] == 200).sum())
    print("\n==== SUMMARY ====")
    print(f"Admin-page rows from API : {total}")
    print(f"Removed by exclusions    : {len(excluded)}")
    print(f"Final rows (all sites)   : {len(final)}  (unique hosts: {final['Domain name'].nunique()})")
    print(f"  HTTP 200               : {n200}")
    print(f"  Not 200                : {len(final) - n200}")
    print("  Status breakdown       :", {k: int(v) for k, v in final['HTTP Status'].astype(str).value_counts().head(8).items()})
    print(f"Rows without custom_tags : {int((final['custom_tags'] == '').sum())}")
    print(f"Output file              : {args.output}")


if __name__ == "__main__":
    main()
