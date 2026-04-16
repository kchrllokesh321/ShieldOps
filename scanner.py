
import subprocess
import json
import sys
import os
import re
import time
import requests
import threading
import itertools

MODEL = "qwen2.5:0.5b"

OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "localhost")
OLLAMA_URL  = f"http://{OLLAMA_HOST}:11434/api/generate"
NVD_URL     = "https://services.nvd.nist.gov/rest/json/cves/2.0"

nvd_cache = {}

# ─────────────────────────────────────────────
#  UI SPINNER UTILITY
# ─────────────────────────────────────────────
class Spinner:
    def __init__(self, message="Processing..."):
        self.spinner = itertools.cycle(['|', '/', '-', '\\'])
        self.delay = 0.1
        self.busy = False
        self.thread = None
        self.message = message

    def spinner_task(self):
        while self.busy:
            sys.stdout.write(f"\r{self.message} {next(self.spinner)}")
            sys.stdout.flush()
            time.sleep(self.delay)
        sys.stdout.write('\r\033[K')
        sys.stdout.flush()

    def start(self):
        self.busy = True
        self.thread = threading.Thread(target=self.spinner_task)
        self.thread.daemon = True
        self.thread.start()

    def stop(self):
        self.busy = False
        if self.thread:
            self.thread.join()

# ─────────────────────────────────────────────
#  CORE LOGIC
# ─────────────────────────────────────────────
def clean(text):
    text = re.sub(r'<\|[^>]+\|>', '', text)
    text = re.sub(r'^\s*\d+\.\s*', '', text, flags=re.MULTILINE)
    text = re.sub(r'Sentence\s+\d+:\s*', '', text, flags=re.IGNORECASE)
    text = re.sub(r'\n+', ' ', text)
    text = re.sub(r'  +', ' ', text)
    return text.strip()

def fetch_nvd(cve_id):
    if cve_id in nvd_cache:
        return nvd_cache[cve_id]
    try:
        resp = requests.get(
            NVD_URL,
            params={"cveId": cve_id},
            timeout=8,
            headers={"User-Agent": "ShieldOps/1.0"}
        )
        if resp.status_code != 200:
            nvd_cache[cve_id] = None
            return None
        data = resp.json()
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            nvd_cache[cve_id] = None
            return None
        cve = vulns[0].get("cve", {})
        descs = cve.get("descriptions", [])
        desc  = next((d["value"] for d in descs if d.get("lang") == "en"), "")
        score   = None
        vector  = None
        metrics = cve.get("metrics", {})
        for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            if key in metrics and metrics[key]:
                m = metrics[key][0]
                cvss = m.get("cvssData", {})
                score  = cvss.get("baseScore")
                vector = cvss.get("attackVector") or cvss.get("accessVector")
                break
        result = {"desc": desc[:400], "score": score, "vector": vector}
        nvd_cache[cve_id] = result
        time.sleep(0.7)
        return result
    except Exception:
        nvd_cache[cve_id] = None
        return None

def run_trivy(image):
    spinner = Spinner(f"[shieldops] Scanning {image} with ShieldOps Engine...")
    spinner.start()
    
    result = subprocess.run([
        "trivy", "image", "--format", "json", "--quiet", "--timeout", "5m", image
    ], capture_output=True, text=True)
    
    spinner.stop()
    print(f"[shieldops] Scan complete for {image}")

    if not result.stdout.strip():
        err = result.stderr[:300]
        if "UNAUTHORIZED" in err or "unable to find" in err:
            print(f"[!] Image not found or requires login.")
            print(f"    Run: docker login")
            print(f"    Then retry: shieldops scan {image}")
        else:
            print(f"[!] Engine error: {err}")
        sys.exit(1)
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        print("[!] Could not parse scan output")
        sys.exit(1)

def parse_cves(trivy_data):
    cves = []
    for result in trivy_data.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            cves.append({
                "id":       vuln.get("VulnerabilityID", ""),
                "pkg":      vuln.get("PkgName", ""),
                "severity": vuln.get("Severity", "UNKNOWN"),
                "fixed":    vuln.get("FixedVersion", "no fix"), # <-- Updated to "no fix"
                "desc":     vuln.get("Description", "")[:200]
            })
    return cves

def score(cves):
    weights = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1}
    penalty = sum(weights.get(c["severity"], 0) for c in cves)
    return max(0, 100 - penalty)

def ask_ollama(prompt):
    try:
        resp = requests.post(OLLAMA_URL, json={
            "model": MODEL,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": 0.1, "num_predict": 130} # <-- Increased limit
        }, timeout=45)
        raw = resp.json().get("response", "")
        return clean(raw)
    except requests.exceptions.Timeout:
        return "timed out"
    except KeyboardInterrupt:
        raise
    except Exception as e:
        return f"unavailable: {e}"

def explain_cve(cve):
    nvd = fetch_nvd(cve["id"])
    if nvd and nvd["desc"]:
        extra = ""
        if nvd["score"]:
            extra += f"CVSS Score: {nvd['score']}. "
        if nvd["vector"]:
            extra += f"Attack Vector: {nvd['vector']}. "
        prompt = (
            f"Package: {cve['pkg']}\n"
            f"CVE: {cve['id']}\n"
            f"{extra}\n"
            f"Technical details: {nvd['desc']}\n\n"
            f"Write exactly 2 short sentences:\n" # <-- Forced conciseness
            f"1) Specifically what can an attacker do with this vulnerability?\n"
            f"2) Exactly what version or action fixes it?\n"
            f"Be specific to this CVE. No generic answers."
        )
    else:
        prompt = (
            f"Package: {cve['pkg']}\n"
            f"CVE: {cve['id']}\n"
            f"Info: {cve['desc']}\n\n"
            f"Write exactly 2 short sentences:\n" # <-- Forced conciseness
            f"1) What can an attacker do?\n"
            f"2) What is the fix?\n"
            f"Be specific. No generic answers."
        )
    return ask_ollama(prompt)

# ─────────────────────────────────────────────
#  TABLE HELPERS
# ─────────────────────────────────────────────
def tbl_divider(cols):
    return "+-" + "-+-".join("-" * w for w in cols) + "-+"

def tbl_row(values, cols):
    return "| " + " | ".join(str(v).ljust(w)[:w] for v, w in zip(values, cols)) + " |"

def wrap_cell(text, width):
    words = text.split()
    lines = []
    line  = ""
    for word in words:
        while len(word) > width:
            if line:
                lines.append(line)
                line = ""
            lines.append(word[:width])
            word = word[width:]
        if len(line) + (1 if line else 0) + len(word) > width:
            lines.append(line)
            line = word
        else:
            line = (line + " " + word).strip() if line else word
    if line:
        lines.append(line)
    return lines if lines else [""]

def print_multiline_row(values, cols, indent="  "):
    wrapped   = [wrap_cell(str(v), w) for v, w in zip(values, cols)]
    max_lines = max(len(w) for w in wrapped)
    rows = []
    for i in range(max_lines):
        row_vals = [w[i] if i < len(w) else "" for w in wrapped]
        rows.append(indent + tbl_row(row_vals, cols))
    return "\n".join(rows)

# ─────────────────────────────────────────────
#  REPORT SECTIONS
# ─────────────────────────────────────────────
def print_section(label, cves, count):
    total = len(cves)
    show  = min(count, total)

    cols = [18, 12, 13, 44, 8]

    print(f"\n  {label} ({total} found)\n")
    print("  " + tbl_divider(cols))
    print("  " + tbl_row(["CVE ID", "Package", "Fix Version", "Risk Summary", "Priority"], cols))
    print("  " + tbl_divider(cols))

    for cve in cves[:show]:
        spinner = Spinner(f"  Analyzing {cve['id']} with {MODEL}...")
        spinner.start()
        
        explanation = explain_cve(cve)
        
        spinner.stop()
        
        priority    = cve["severity"].capitalize()
        values      = [cve["id"], cve["pkg"], cve["fixed"], explanation, priority]
        print(print_multiline_row(values, cols))
        print("  " + tbl_divider(cols))

    if total > show:
        ids  = "  ".join(c["id"] for c in cves[show:show + 3])
        more = total - show
        print(f"\n  ... and {more} more: {ids}{'  ...' if more > 3 else ''}\n")

def print_low(lows):
    total = len(lows)
    cols  = [18, 12, 13, 8]

    print(f"\n  LOW ({total} found — no AI needed)\n")
    print("  " + tbl_divider(cols))
    print("  " + tbl_row(["CVE ID", "Package", "Fix Version", "Priority"], cols))
    print("  " + tbl_divider(cols))

    for cve in lows[:6]:
        values = [cve["id"], cve["pkg"], cve["fixed"], "Low"]
        print(print_multiline_row(values, cols))
        print("  " + tbl_divider(cols))

    if total > 6:
        print(f"\n  ... and {total - 6} more Low CVEs")
    print()

def print_report(image, cves, sec_score):
    criticals = [c for c in cves if c["severity"] == "CRITICAL"]
    highs     = [c for c in cves if c["severity"] == "HIGH"]
    mediums   = [c for c in cves if c["severity"] == "MEDIUM"]
    lows      = [c for c in cves if c["severity"] == "LOW"]

    # <-- ADDED: Dynamic check for "no fix"
    has_no_fix = any(c["fixed"] == "no fix" for c in cves)

    status = "GOOD" if sec_score >= 70 else "NEEDS ATTENTION"

    print()
    print("=" * 70)
    print(f"  ShieldOps — Security Report")
    print(f"  Image  : {image}")
    print(f"  Score  : {sec_score}/100  [{status}]")
    print(f"  Model  : {MODEL}  |  Engine: ShieldOps Core + NVD")
    print("=" * 70)

    sum_cols = [10, 6]
    print()
    print("  " + tbl_divider(sum_cols))
    print("  " + tbl_row(["Severity", "Count"], sum_cols))
    print("  " + tbl_divider(sum_cols))
    for lbl, lst in [("CRITICAL", criticals), ("HIGH", highs), ("MEDIUM", mediums), ("LOW", lows)]:
        print("  " + tbl_row([lbl, str(len(lst))], sum_cols))
    print("  " + tbl_divider(sum_cols))

    if not cves:
        print("\n  No vulnerabilities — image is clean!\n")
        return

    total = len(cves)
    if total > 500:
        c_exp, h_exp, m_exp = 1, 1, 0
    elif total > 100:
        c_exp, h_exp, m_exp = 2, 2, 1
    else:
        c_exp, h_exp, m_exp = 3, 3, 2

    print(f"\n  AI explanations — enriched from NVD database\n")

    if criticals:
        print_section("CRITICAL", criticals, c_exp)
    if highs:
        print_section("HIGH", highs, h_exp)
    if mediums and m_exp > 0:
        print_section("MEDIUM", mediums, m_exp)
    elif mediums:
        ids = "  ".join(c["id"] for c in mediums[:4])
        print(f"\n  MEDIUM ({len(mediums)} found — skipped for speed)")
        print(f"  {ids}{'  ...' if len(mediums) > 4 else ''}\n")
    if lows:
        print_low(lows)

    print()
    print("=" * 70)
    if criticals:
        print(f"  Action : Fix {len(criticals)} Critical CVEs immediately.")
    elif highs:
        print(f"  Action : Fix {len(highs)} High CVEs.")
    else:
        print(f"  Action : Review Medium CVEs.")
        
    # <-- ADDED: Dynamic footer note
    if has_no_fix:
        print(f"  Note   : 'no fix' means the base OS has not released a patch yet.")
        
    print("=" * 70)
    print()

if __name__ == "__main__":
    if len(sys.argv) < 2 or (len(sys.argv) == 2 and sys.argv[1] == "scan"):
        print("Usage: shieldops scan <image>")
        sys.exit(1)

    image = sys.argv[2] if sys.argv[1] == "scan" and len(sys.argv) >= 3 else sys.argv[1]

    try:
        data      = run_trivy(image)
        cves      = parse_cves(data)
        sec_score = score(cves)
        print_report(image, cves, sec_score)
    except KeyboardInterrupt:
        print("\n[shieldops] Cancelled by user.")
        sys.exit(0)w