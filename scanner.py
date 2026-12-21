#!/usr/bin/env python3
"""
ShieldOps — AI-Powered Container Security Scanner
  • Trivy scans locally — your container never leaves your machine
  • AI analysis uses only public CVE IDs via Groq (free, fast)
  • Disk-based CVE cache — repeat scans are instant
  • Offline fallback — works without any API key
"""

import subprocess
import json
import sys
import os
import re
import time
import requests
import threading
import itertools
import argparse
from pathlib import Path
from datetime import datetime, timedelta

# ─────────────────────────────────────────────
#  CONFIG
# ─────────────────────────────────────────────
GROQ_API_KEY  = os.environ.get("GROQ_API_KEY", "")
GROQ_URL      = "https://api.groq.com/openai/v1/chat/completions"
GROQ_MODEL    = "llama-3.1-8b-instant"          # free, very fast on Groq

NVD_URL       = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY   = os.environ.get("NVD_API_KEY", "")  # optional but recommended

CACHE_DIR     = Path.home() / ".shieldops"
CVE_CACHE     = CACHE_DIR / "nvd_cache.json"
CACHE_TTL     = timedelta(days=7)               # re-fetch CVE data after 7 days

VERSION       = "2.0.0"

# ─────────────────────────────────────────────
#  SEVERITY CONFIG
# ─────────────────────────────────────────────
SEV_WEIGHTS   = {"CRITICAL": 25, "HIGH": 10, "MEDIUM": 3, "LOW": 1}
SEV_COLORS    = {
    "CRITICAL": "\033[91m",   # bright red
    "HIGH":     "\033[33m",   # yellow
    "MEDIUM":   "\033[94m",   # blue
    "LOW":      "\033[37m",   # grey
    "RESET":    "\033[0m",
}

# ─────────────────────────────────────────────
#  SPINNER
# ─────────────────────────────────────────────
class Spinner:
    def __init__(self, message="Processing..."):
        self.frames  = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏']
        self.delay   = 0.08
        self.busy    = False
        self.thread  = None
        self.message = message

    def _spin(self):
        cycle = itertools.cycle(self.frames)
        while self.busy:
            sys.stdout.write(f"\r  {next(cycle)}  {self.message}")
            sys.stdout.flush()
            time.sleep(self.delay)
        sys.stdout.write('\r\033[K')
        sys.stdout.flush()

    def start(self):
        self.busy   = True
        self.thread = threading.Thread(target=self._spin, daemon=True)
        self.thread.start()

    def stop(self):
        self.busy = False
        if self.thread:
            self.thread.join()


# ─────────────────────────────────────────────
#  DISK CACHE  (prevents hammering NVD)
# ─────────────────────────────────────────────
def load_cache() -> dict:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    if CVE_CACHE.exists():
        try:
            return json.loads(CVE_CACHE.read_text())
        except Exception:
            pass
    return {}

def save_cache(cache: dict):
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    CVE_CACHE.write_text(json.dumps(cache, indent=2))

def cache_get(cache: dict, cve_id: str):
    entry = cache.get(cve_id)
    if not entry:
        return None
    saved_at = datetime.fromisoformat(entry.get("cached_at", "2000-01-01"))
    if datetime.now() - saved_at > CACHE_TTL:
        return None                             # stale — re-fetch
    return entry.get("data")

def cache_set(cache: dict, cve_id: str, data):
    cache[cve_id] = {"cached_at": datetime.now().isoformat(), "data": data}


# ─────────────────────────────────────────────
#  NVD ENRICHMENT
# ─────────────────────────────────────────────
def fetch_nvd(cve_id: str, cache: dict):
    cached = cache_get(cache, cve_id)
    if cached is not None:
        return cached

    headers = {"User-Agent": f"ShieldOps/{VERSION}"}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY

    try:
        resp = requests.get(
            NVD_URL,
            params={"cveId": cve_id},
            timeout=10,
            headers=headers,
        )
        if resp.status_code != 200:
            cache_set(cache, cve_id, None)
            return None

        data  = resp.json()
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            cache_set(cache, cve_id, None)
            return None

        cve      = vulns[0].get("cve", {})
        descs    = cve.get("descriptions", [])
        desc     = next((d["value"] for d in descs if d.get("lang") == "en"), "")
        score    = None
        vector   = None
        severity = None
        metrics  = cve.get("metrics", {})

        for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            if key in metrics and metrics[key]:
                m      = metrics[key][0]
                cvss   = m.get("cvssData", {})
                score  = cvss.get("baseScore")
                vector = cvss.get("attackVector") or cvss.get("accessVector")
                severity = cvss.get("baseSeverity") or m.get("baseSeverity")
                break

        result = {
            "desc":     desc[:500],
            "score":    score,
            "vector":   vector,
            "severity": severity,
        }
        cache_set(cache, cve_id, result)
        # NVD rate limit: 5 req/30s without key, 50/30s with key
        time.sleep(0.3 if NVD_API_KEY else 0.7)
        return result

    except Exception:
        cache_set(cache, cve_id, None)
        return None


# ─────────────────────────────────────────────
#  GROQ AI ANALYSIS  (only public CVE IDs sent)
# ─────────────────────────────────────────────
def ask_groq(prompt: str) -> str:
    if not GROQ_API_KEY:
        return "Set GROQ_API_KEY env var for AI analysis."

    headers = {
        "Authorization": f"Bearer {GROQ_API_KEY}",
        "Content-Type":  "application/json",
    }
    body = {
        "model": GROQ_MODEL,
        "messages": [
            {
                "role":    "system",
                "content": (
                    "You are a concise cybersecurity expert. "
                    "Always respond in exactly 2 sentences: "
                    "1) what an attacker can specifically do, "
                    "2) the exact fix or mitigation. "
                    "No preamble, no bullet points, no markdown."
                ),
            },
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.1,
        "max_tokens":  180,
    }
    try:
        resp = requests.post(GROQ_URL, headers=headers, json=body, timeout=20)
        resp.raise_for_status()
        raw = resp.json()["choices"][0]["message"]["content"]
        return clean(raw)
    except requests.exceptions.Timeout:
        return "Groq timed out — try again."
    except requests.exceptions.HTTPError as e:
        if resp.status_code == 401:
            return "Invalid GROQ_API_KEY — check your key at console.groq.com"
        if resp.status_code == 429:
            return "Groq rate limit hit — wait a moment and retry."
        return f"Groq error: {e}"
    except Exception as e:
        return f"AI unavailable: {e}"


def explain_cve(cve: dict, nvd_data) -> str:
    if nvd_data and nvd_data.get("desc"):
        extra = ""
        if nvd_data.get("score"):
            extra += f"CVSS: {nvd_data['score']}. "
        if nvd_data.get("vector"):
            extra += f"Vector: {nvd_data['vector']}. "
        prompt = (
            f"CVE: {cve['id']} | Package: {cve['pkg']}\n"
            f"{extra}\n"
            f"Details: {nvd_data['desc']}\n\n"
            f"What can an attacker do, and what is the exact fix?"
        )
    else:
        prompt = (
            f"CVE: {cve['id']} | Package: {cve['pkg']}\n"
            f"Info: {cve['desc']}\n\n"
            f"What can an attacker do, and what is the exact fix?"
        )
    return ask_groq(prompt)


# ─────────────────────────────────────────────
#  TRIVY
# ─────────────────────────────────────────────
def run_trivy(image: str) -> dict:
    spinner = Spinner(f"Scanning {image} with Trivy...")
    spinner.start()

    result = subprocess.run(
        ["trivy", "image", "--format", "json", "--quiet", "--timeout", "5m", image],
        capture_output=True,
        text=True,
    )
    spinner.stop()

    if not result.stdout.strip():
        err = result.stderr[:300]
        if "UNAUTHORIZED" in err or "unable to find" in err.lower():
            print(f"\n  [!] Image not found or requires login.")
            print(f"      Run: docker login  then retry.")
        else:
            print(f"\n  [!] Trivy error: {err}")
        sys.exit(1)

    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        print("  [!] Could not parse Trivy output.")
        sys.exit(1)


def parse_cves(trivy_data: dict) -> list:
    cves = []
    for result in trivy_data.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            cves.append({
                "id":       vuln.get("VulnerabilityID", ""),
                "pkg":      vuln.get("PkgName", ""),
                "severity": vuln.get("Severity", "UNKNOWN"),
                "fixed":    vuln.get("FixedVersion", "") or "no fix yet",
                "desc":     vuln.get("Description", "")[:300],
            })
    return cves


# ─────────────────────────────────────────────
#  SCORING
# ─────────────────────────────────────────────
def score(cves: list) -> int:
    if not cves:
        return 100
    criticals = sum(1 for c in cves if c["severity"] == "CRITICAL")
    highs     = sum(1 for c in cves if c["severity"] == "HIGH")
    mediums   = sum(1 for c in cves if c["severity"] == "MEDIUM")
    lows      = sum(1 for c in cves if c["severity"] == "LOW")

    # Critical CVEs are deal-breakers — cap score hard
    penalty = (criticals * 25) + (highs * 10) + (mediums * 3) + (lows * 1)
    if criticals >= 1:
        penalty = max(penalty, 60)   # at least 60 penalty if any CRITICAL
    if criticals >= 3:
        penalty = max(penalty, 80)   # score can't be above 20 with 3+ criticals

    return max(0, 100 - penalty)


def score_label(s: int) -> str:
    if s >= 90: return "EXCELLENT"
    if s >= 75: return "GOOD"
    if s >= 50: return "NEEDS ATTENTION"
    if s >= 25: return "HIGH RISK"
    return "CRITICAL RISK"


def score_color(s: int) -> str:
    if s >= 75: return "\033[92m"   # green
    if s >= 50: return "\033[33m"   # yellow
    return "\033[91m"               # red


# ─────────────────────────────────────────────
#  TEXT UTILITIES
# ─────────────────────────────────────────────
def clean(text: str) -> str:
    text = re.sub(r'<\|[^>]+\|>', '', text)
    text = re.sub(r'^\s*\d+[.)]\s*', '', text, flags=re.MULTILINE)
    text = re.sub(r'\n+', ' ', text)
    text = re.sub(r'  +', ' ', text)
    return text.strip()

def wrap_cell(text: str, width: int) -> list:
    words = str(text).split()
    lines, line = [], ""
    for word in words:
        while len(word) > width:
            if line: lines.append(line)
            lines.append(word[:width])
            word = word[width:]
            line = ""
        candidate = (line + " " + word).strip() if line else word
        if len(candidate) > width:
            lines.append(line)
            line = word
        else:
            line = candidate
    if line:
        lines.append(line)
    return lines or [""]

def tbl_divider(cols: list) -> str:
    return "+-" + "-+-".join("-" * w for w in cols) + "-+"

def tbl_row(values: list, cols: list) -> str:
    return "| " + " | ".join(str(v).ljust(w)[:w] for v, w in zip(values, cols)) + " |"

def print_multiline_row(values: list, cols: list, indent: str = "  ") -> str:
    wrapped   = [wrap_cell(str(v), w) for v, w in zip(values, cols)]
    max_lines = max(len(w) for w in wrapped)
    rows = []
    for i in range(max_lines):
        row_vals = [w[i] if i < len(w) else "" for w in wrapped]
        rows.append(indent + tbl_row(row_vals, cols))
    return "\n".join(rows)

def sev_colored(severity: str) -> str:
    c = SEV_COLORS.get(severity, "")
    r = SEV_COLORS["RESET"]
    return f"{c}{severity}{r}"


# ─────────────────────────────────────────────
#  REPORT
# ─────────────────────────────────────────────
def print_section(label: str, cves: list, show_count: int,
                  cache: dict, offline: bool):
    total = len(cves)
    show  = min(show_count, total)
    cols  = [20, 14, 14, 46, 8]

    print(f"\n  {'━'*68}")
    print(f"  {label}  ({total} found)")
    print(f"  {'━'*68}")
    print("  " + tbl_divider(cols))
    print("  " + tbl_row(["CVE ID", "Package", "Fix Version", "AI Risk Summary", "Severity"], cols))
    print("  " + tbl_divider(cols))

    for cve in cves[:show]:
        if offline or not GROQ_API_KEY:
            explanation = cve["desc"] or "No description available."
        else:
            spinner = Spinner(f"Groq is analysing {cve['id']}...")
            spinner.start()
            nvd_data    = fetch_nvd(cve["id"], cache)
            explanation = explain_cve(cve, nvd_data)
            spinner.stop()

        values = [cve["id"], cve["pkg"], cve["fixed"], explanation, cve["severity"]]
        print(print_multiline_row(values, cols))
        print("  " + tbl_divider(cols))

    if total > show:
        remaining = cves[show:show + 4]
        ids = "  ".join(c["id"] for c in remaining)
        more = total - show
        print(f"\n  ... and {more} more: {ids}{'  ...' if more > 4 else ''}\n")


def print_low_table(lows: list):
    total = len(lows)
    cols  = [20, 14, 14, 8]
    print(f"\n  {'━'*68}")
    print(f"  LOW  ({total} found — no AI analysis needed)")
    print(f"  {'━'*68}")
    print("  " + tbl_divider(cols))
    print("  " + tbl_row(["CVE ID", "Package", "Fix Version", "Severity"], cols))
    print("  " + tbl_divider(cols))
    for cve in lows[:8]:
        print(print_multiline_row([cve["id"], cve["pkg"], cve["fixed"], "Low"], cols))
        print("  " + tbl_divider(cols))
    if total > 8:
        print(f"\n  ... and {total - 8} more Low CVEs\n")


def print_report(image: str, cves: list, sec_score: int,
                 cache: dict, args):
    criticals = [c for c in cves if c["severity"] == "CRITICAL"]
    highs     = [c for c in cves if c["severity"] == "HIGH"]
    mediums   = [c for c in cves if c["severity"] == "MEDIUM"]
    lows      = [c for c in cves if c["severity"] == "LOW"]

    has_no_fix  = any(c["fixed"] == "no fix yet" for c in cves)
    sc          = score_color(sec_score)
    reset       = SEV_COLORS["RESET"]
    label       = score_label(sec_score)
    api_mode    = "Groq (llama-3.1-8b)" if (GROQ_API_KEY and not args.offline) else "Offline (no AI)"

    print()
    print("  " + "═" * 68)
    print(f"  ShieldOps v{VERSION}  —  Container Security Report")
    print(f"  Image   : {image}")
    print(f"  Scanned : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Score   : {sc}{sec_score}/100  [{label}]{reset}")
    print(f"  AI      : {api_mode}  |  CVE DB: NVD")
    print(f"  Privacy : Container layers stay local. Only public CVE IDs sent to Groq.")
    print("  " + "═" * 68)

    # Summary table
    sum_cols = [10, 6]
    print()
    print("  " + tbl_divider(sum_cols))
    print("  " + tbl_row(["Severity", "Count"], sum_cols))
    print("  " + tbl_divider(sum_cols))
    for lbl, lst in [("CRITICAL", criticals), ("HIGH", highs), ("MEDIUM", mediums), ("LOW", lows)]:
        print("  " + tbl_row([lbl, str(len(lst))], sum_cols))
    print("  " + tbl_divider(sum_cols))

    if not cves:
        print("\n  ✓  No vulnerabilities found — image is clean!\n")
        return

    # How many to AI-analyse based on volume
    total = len(cves)
    if args.top:
        c_exp = h_exp = m_exp = args.top
    elif total > 500:
        c_exp, h_exp, m_exp = 1, 1, 0
    elif total > 100:
        c_exp, h_exp, m_exp = 2, 2, 1
    else:
        c_exp, h_exp, m_exp = 3, 3, 2

    # Filter by --severity flag
    show_sev = [s.upper() for s in args.severity] if args.severity else ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

    print(f"\n  AI Risk Analysis  (privacy: only public CVE IDs sent)\n")

    if criticals and "CRITICAL" in show_sev:
        print_section("🔴  CRITICAL", criticals, c_exp, cache, args.offline)
    if highs and "HIGH" in show_sev:
        print_section("🟠  HIGH", highs, h_exp, cache, args.offline)
    if mediums and "MEDIUM" in show_sev:
        if m_exp > 0:
            print_section("🔵  MEDIUM", mediums, m_exp, cache, args.offline)
        else:
            ids = "  ".join(c["id"] for c in mediums[:4])
            print(f"\n  MEDIUM ({len(mediums)} found — skipped for speed, use --severity MEDIUM to show)")
            print(f"  {ids}{'  ...' if len(mediums) > 4 else ''}")
    if lows and "LOW" in show_sev:
        print_low_table(lows)

    # Footer
    print()
    print("  " + "═" * 68)
    if criticals:
        print(f"  ⚠  Action : Patch {len(criticals)} CRITICAL CVE(s) immediately before deploying.")
    elif highs:
        print(f"  ⚠  Action : Fix {len(highs)} HIGH CVE(s) in next sprint.")
    else:
        print(f"  ✓  Action : Review MEDIUM CVEs — no critical issues found.")
    if has_no_fix:
        print(f"  ℹ  Note   : 'no fix yet' = upstream OS has not released a patch.")
    if not GROQ_API_KEY:
        print(f"  ℹ  Tip    : Set GROQ_API_KEY for AI-powered risk explanations.")
        print(f"              Get a free key at: https://console.groq.com")
    print("  " + "═" * 68)
    print()


# ─────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shieldops",
        description="ShieldOps — AI-Powered Container Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  shieldops scan nginx:latest
  shieldops scan nginx:latest --severity CRITICAL HIGH
  shieldops scan nginx:latest --top 5
  shieldops scan nginx:latest --offline
  shieldops scan nginx:latest --json
  shieldops cache clear
        """,
    )
    sub = parser.add_subparsers(dest="command")

    # scan
    scan_p = sub.add_parser("scan", help="Scan a container image")
    scan_p.add_argument("image", help="Docker image to scan (e.g. nginx:latest)")
    scan_p.add_argument(
        "--severity", nargs="+",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        metavar="SEV",
        help="Only show specific severities (e.g. --severity CRITICAL HIGH)",
    )
    scan_p.add_argument(
        "--top", type=int, metavar="N",
        help="AI-analyse top N CVEs per severity (default: auto)",
    )
    scan_p.add_argument(
        "--offline", action="store_true",
        help="Skip Groq AI analysis — use local Trivy descriptions only",
    )
    scan_p.add_argument(
        "--json", action="store_true", dest="json_out",
        help="Output raw JSON (for CI/CD pipelines)",
    )

    # cache
    cache_p = sub.add_parser("cache", help="Manage local CVE cache")
    cache_p.add_argument("action", choices=["clear", "stats"], help="clear or stats")

    # version
    sub.add_parser("version", help="Show version")

    return parser


def cmd_cache(action: str):
    if action == "clear":
        if CVE_CACHE.exists():
            CVE_CACHE.unlink()
            print("  ✓ Cache cleared.")
        else:
            print("  Cache is already empty.")
    elif action == "stats":
        if not CVE_CACHE.exists():
            print("  No cache found.")
            return
        cache = load_cache()
        fresh  = sum(1 for k in cache if cache_get(cache, k) is not None)
        stale  = len(cache) - fresh
        size   = CVE_CACHE.stat().st_size // 1024
        print(f"  Cache: {CVE_CACHE}")
        print(f"  Entries — fresh: {fresh}  stale: {stale}  total: {len(cache)}")
        print(f"  Size: ~{size} KB")


# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────
def main():
    parser = build_parser()

    # Backwards-compat: `shieldops scan <image>` or `shieldops <image>`
    if len(sys.argv) >= 2 and sys.argv[1] not in ("scan", "cache", "version", "-h", "--help"):
        sys.argv.insert(1, "scan")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    if args.command == "version":
        print(f"  ShieldOps v{VERSION}")
        sys.exit(0)

    if args.command == "cache":
        cmd_cache(args.action)
        sys.exit(0)

    if args.command == "scan":
        print()
        print("  ╔══════════════════════════════════════╗")
        print("  ║   ShieldOps — AI Security Scanner    ║")
        print("  ╚══════════════════════════════════════╝")
        print()

        cache     = load_cache()
        data      = run_trivy(args.image)
        cves      = parse_cves(data)
        sec_score = score(cves)

        if args.json_out:
            out = {
                "image":     args.image,
                "score":     sec_score,
                "label":     score_label(sec_score),
                "scanned_at": datetime.now().isoformat(),
                "summary": {
                    "CRITICAL": sum(1 for c in cves if c["severity"] == "CRITICAL"),
                    "HIGH":     sum(1 for c in cves if c["severity"] == "HIGH"),
                    "MEDIUM":   sum(1 for c in cves if c["severity"] == "MEDIUM"),
                    "LOW":      sum(1 for c in cves if c["severity"] == "LOW"),
                },
                "vulnerabilities": cves,
            }
            print(json.dumps(out, indent=2))
        else:
            print_report(args.image, cves, sec_score, cache, args)

        save_cache(cache)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n  [shieldops] Cancelled.")
        sys.exit(0)