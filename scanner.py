import subprocess
import json
import sys
import os
import re
import time
import requests

MODEL = "qwen2.5:0.5b"

OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "localhost")
OLLAMA_PORT = os.environ.get("OLLAMA_PORT", "11434")
OLLAMA_URL  = f"http://{OLLAMA_HOST}:{OLLAMA_PORT}/api/generate"
NVD_URL     = "https://services.nvd.nist.gov/rest/json/cves/2.0"

nvd_cache = {}

def clean(text):
    text = re.sub(r'<\|[^>]+\|>', '', text)
    text = re.sub(r'^\s*\d+\.\s*', '', text, flags=re.MULTILINE)
    text = re.sub(r'Sentence\s+\d+:\s*', '', text, flags=re.IGNORECASE)
    text = re.sub(r'\n+', ' ', text)
    text = re.sub(r'  +', ' ', text)
    return text.strip()

def wrap(text, width=54, indent="         "):
    words = text.split()
    lines = []
    line  = ""
    for word in words:
        if len(line) + len(word) + 1 > width:
            lines.append(line.rstrip())
            line = indent + word + " "
        else:
            line += word + " "
    if line.strip():
        lines.append(line.rstrip())
    return "\n".join(lines)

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
        data  = resp.json()
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            nvd_cache[cve_id] = None
            return None
        cve  = vulns[0].get("cve", {})
        descs = cve.get("descriptions", [])
        desc  = next((d["value"] for d in descs if d.get("lang") == "en"), "")
        score  = None
        vector = None
        metrics = cve.get("metrics", {})
        for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            if key in metrics and metrics[key]:
                m     = metrics[key][0]
                cvss  = m.get("cvssData", {})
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

def pull_image(image):
    # Pull image using host Docker daemon (uses host credentials automatically)
    # This is more reliable than mounting docker config files
    print(f"[shieldops] Pulling {image}...", flush=True)
    result = subprocess.run(
        ["docker", "pull", image],
        capture_output=True, text=True
    )
    if result.returncode != 0:
        err = result.stderr[:300]
        if "unauthorized" in err.lower() or "not found" in err.lower():
            print(f"[!] Cannot pull image — not found or login required.")
            print(f"    Run: docker login")
            print(f"    Then retry: shieldops scan {image}")
        else:
            print(f"[!] Pull error: {err}")
        sys.exit(1)

def run_scan(image):
    print(f"[shieldops] Scanning {image}...", flush=True)

    # Try scan directly first
    result = subprocess.run([
        "trivy", "image",
        "--format", "json",
        "--quiet",
        "--timeout", "5m",
        image
    ], capture_output=True, text=True)

    # If scan fails due to auth — pull via host docker then retry
    if not result.stdout.strip():
        err = result.stderr
        if "UNAUTHORIZED" in err or "unable to find" in err or "not found" in err.lower():
            print(f"[shieldops] Private image detected — pulling via Docker...", flush=True)
            pull_image(image)
            # Retry scan after pull
            result = subprocess.run([
                "trivy", "image",
                "--format", "json",
                "--quiet",
                "--timeout", "5m",
                image
            ], capture_output=True, text=True)

    if not result.stdout.strip():
        print(f"[!] Scan error: {result.stderr[:300]}")
        sys.exit(1)

    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        print("[!] Could not parse scan output")
        sys.exit(1)

def parse_cves(data):
    cves = []
    for result in data.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            cves.append({
                "id":       vuln.get("VulnerabilityID", ""),
                "pkg":      vuln.get("PkgName", ""),
                "severity": vuln.get("Severity", "UNKNOWN"),
                "fixed":    vuln.get("FixedVersion", "not fixed"),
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
            "options": {"temperature": 0.1, "num_predict": 70}
        }, timeout=45)
        return clean(resp.json().get("response", ""))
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
        if nvd["score"]:  extra += f"CVSS: {nvd['score']}. "
        if nvd["vector"]: extra += f"Vector: {nvd['vector']}. "
        prompt = (
            f"Package: {cve['pkg']}\n"
            f"Vulnerability: {cve['id']}\n"
            f"{extra}\n"
            f"Technical details: {nvd['desc']}\n\n"
            f"Write exactly 2 sentences:\n"
            f"1) Specifically what can an attacker do?\n"
            f"2) Exactly what version or action fixes it?\n"
            f"Be specific to this CVE. No generic answers."
        )
    else:
        prompt = (
            f"Package: {cve['pkg']}\n"
            f"Vulnerability: {cve['id']}\n"
            f"Info: {cve['desc']}\n\n"
            f"Write exactly 2 sentences:\n"
            f"1) What can an attacker do?\n"
            f"2) What is the fix?\n"
            f"Be specific. No generic answers."
        )
    return ask_ollama(prompt)

def divider():
    print("-" * 60)

def print_section(label, cves, count):
    total = len(cves)
    show  = min(count, total)
    print(f"\n  {label} ({total} found)\n")
    for cve in cves[:show]:
        print(f"  CVE  : {cve['id']}")
        print(f"  Pkg  : {cve['pkg']}")
        print(f"  Fix  : {cve['fixed']}")
        nvd = nvd_cache.get(cve['id'])
        if nvd and nvd.get("score"):
            print(f"  CVSS : {nvd['score']} / 10  ({nvd.get('vector', '')})")
        explanation = explain_cve(cve)
        print(wrap(f"  AI   : {explanation}"))
        print()
    if total > show:
        ids  = "  ".join(c['id'] for c in cves[show:show+3])
        more = total - show
        print(f"  ... and {more} more: {ids}{'  ...' if more > 3 else ''}\n")

def print_low(lows):
    total = len(lows)
    print(f"\n  LOW ({total} found)\n")
    for cve in lows[:6]:
        print(f"  {cve['id']}  |  {cve['pkg']}  |  fix: {cve['fixed']}")
    if total > 6:
        print(f"  ... and {total-6} more")
    print()

def print_report(image, cves, sec_score):
    criticals = [c for c in cves if c["severity"] == "CRITICAL"]
    highs     = [c for c in cves if c["severity"] == "HIGH"]
    mediums   = [c for c in cves if c["severity"] == "MEDIUM"]
    lows      = [c for c in cves if c["severity"] == "LOW"]

    status = "GOOD" if sec_score >= 70 else "NEEDS ATTENTION"

    print()
    print("=" * 60)
    print(f"  ShieldOps Security Report")
    print(f"  Image  : {image}")
    print(f"  Score  : {sec_score}/100  [{status}]")
    print(f"  Engine : ShieldOps v1.0")
    print("=" * 60)
    print(f"  CRITICAL {len(criticals):>4}  |  HIGH {len(highs):>4}  |  MEDIUM {len(mediums):>4}  |  LOW {len(lows):>4}")
    print("=" * 60)

    if not cves:
        print("\n  No vulnerabilities detected — image is clean!\n")
        return

    total = len(cves)
    if total > 500:   c_exp, h_exp, m_exp = 1, 1, 0
    elif total > 100: c_exp, h_exp, m_exp = 2, 2, 1
    else:             c_exp, h_exp, m_exp = 3, 3, 2

    print(f"\n  AI-powered analysis — {MODEL}\n")
    divider()

    if criticals:
        print_section("CRITICAL", criticals, c_exp); divider()
    if highs:
        print_section("HIGH", highs, h_exp); divider()
    if mediums and m_exp > 0:
        print_section("MEDIUM", mediums, m_exp); divider()
    elif mediums:
        ids = "  ".join(c['id'] for c in mediums[:4])
        print(f"\n  MEDIUM ({len(mediums)} found — skipped for speed)")
        print(f"  {ids}{'  ...' if len(mediums) > 4 else ''}\n")
        divider()
    if lows:
        print_low(lows); divider()

    print()
    print("=" * 60)
    if criticals:   print(f"  Action : Fix {len(criticals)} Critical vulnerabilities immediately.")
    elif highs:     print(f"  Action : Fix {len(highs)} High severity vulnerabilities.")
    else:           print(f"  Action : Review Medium severity vulnerabilities.")
    print(f"  Report : https://github.com/kchrllokesh321/ShieldOps")
    print("=" * 60)
    print()

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: shieldops scan <image>")
        sys.exit(1)

    image = sys.argv[2] if sys.argv[1] == "scan" and len(sys.argv) >= 3 else sys.argv[1]

    try:
        data      = run_scan(image)
        cves      = parse_cves(data)
        sec_score = score(cves)
        print_report(image, cves, sec_score)
    except KeyboardInterrupt:
        print("\n[shieldops] Cancelled.")
        sys.exit(0)