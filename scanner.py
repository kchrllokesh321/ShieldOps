import subprocess
import json
import sys
import os
import re
import requests

MODEL = "qwen2.5:0.5b"  # Fast, clean, reliable for short explanations

OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "localhost")
OLLAMA_URL  = f"http://{OLLAMA_HOST}:11434/api/generate"

# ── Strip model noise tokens ──
def clean(text):
    # Remove special tokens like <|endoftext|> <|im_start|> <|im_end|> etc
    text = re.sub(r'<\|[^>]+\|>', '', text)
    return text.strip()

# ── Trivy scan ──
def run_trivy(image):
    print(f"[shieldops] Scanning {image}...", flush=True)
    result = subprocess.run([
        "trivy", "image",
        "--format", "json",
        "--quiet",
        "--timeout", "5m",
        image
    ], capture_output=True, text=True)

    if not result.stdout.strip():
        print(f"[!] Trivy error: {result.stderr[:200]}")
        sys.exit(1)
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        print("[!] Could not parse Trivy output")
        sys.exit(1)

# ── Parse CVEs ──
def parse_cves(trivy_data):
    cves = []
    for result in trivy_data.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            cves.append({
                "id":       vuln.get("VulnerabilityID", ""),
                "pkg":      vuln.get("PkgName", ""),
                "severity": vuln.get("Severity", "UNKNOWN"),
                "fixed":    vuln.get("FixedVersion", "not fixed"),
                "desc":     vuln.get("Description", "")[:200]
            })
    return cves

# ── Score ──
def score(cves):
    weights = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1}
    penalty = sum(weights.get(c["severity"], 0) for c in cves)
    return max(0, 100 - penalty)

# ── Ask Ollama — non-streaming, clean, reliable ──
def ask_ollama(prompt):
    try:
        resp = requests.post(OLLAMA_URL, json={
            "model": MODEL,
            "prompt": prompt,
            "stream": False,
            "options": {
                "temperature": 0.3,   # Low temp = focused, no rambling
                "num_predict": 120    # Max 120 tokens — short and sharp
            }
        }, timeout=45)
        raw = resp.json().get("response", "")
        return clean(raw)
    except requests.exceptions.Timeout:
        return "timed out — try again"
    except KeyboardInterrupt:
        raise
    except Exception as e:
        return f"unavailable: {e}"

# ── Explain one CVE ──
def explain_cve(cve):
    prompt = (
        f"Security vulnerability: {cve['id']} in {cve['pkg']}.\n"
        f"Details: {cve['desc']}\n\n"
        f"Give exactly:\n"
        f"1. One sentence: what can an attacker do?\n"
        f"2. One sentence: what is the fix?\n"
        f"Be brief and technical."
    )
    result = ask_ollama(prompt)
    print(f"  {result}")

# ── Print section ──
def print_section(label, cves, count):
    total = len(cves)
    show  = min(count, total)
    print(f"[{label} — {total} total, {show} explained]\n")

    for cve in cves[:show]:
        print(f"  CVE : {cve['id']}")
        print(f"  Pkg : {cve['pkg']}")
        print(f"  Fix : {cve['fixed']}")
        print(f"  AI  : ", end="", flush=True)
        explain_cve(cve)
        print()

    if total > show:
        ids = ", ".join(c['id'] for c in cves[show:show+4])
        more = total - show
        print(f"  + {more} more: {ids}{'...' if more > 4 else ''}\n")

# ── Print Low — no AI ──
def print_low(lows):
    total = len(lows)
    print(f"[LOW — {total} total — listed only]\n")
    for cve in lows[:6]:
        print(f"  {cve['id']} | {cve['pkg']} | fix: {cve['fixed']}")
    if total > 6:
        print(f"  + {total-6} more Low CVEs")
    print()

# ── Full report ──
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
    print(f"  AI     : {MODEL}")
    print("=" * 60)
    print(f"  CRITICAL : {len(criticals)}")
    print(f"  HIGH     : {len(highs)}")
    print(f"  MEDIUM   : {len(mediums)}")
    print(f"  LOW      : {len(lows)}")
    print("=" * 60)
    print()

    if not cves:
        print("  No vulnerabilities — image is clean!")
        return

    # Smart cap based on image size
    total = len(cves)
    if total > 500:
        c_exp, h_exp, m_exp = 1, 1, 0
    elif total > 100:
        c_exp, h_exp, m_exp = 2, 2, 1
    else:
        c_exp, h_exp, m_exp = 3, 3, 2

    print(f"[shieldops] AI analysis with {MODEL}...\n")

    if criticals:
        print_section("CRITICAL", criticals, c_exp)
    if highs:
        print_section("HIGH", highs, h_exp)
    if mediums and m_exp > 0:
        print_section("MEDIUM", mediums, m_exp)
    elif mediums:
        print(f"[MEDIUM — {len(mediums)} total — skipped for speed]\n")
        ids = ", ".join(c['id'] for c in mediums[:5])
        print(f"  Top: {ids}{'...' if len(mediums) > 5 else ''}\n")
    if lows:
        print_low(lows)

    print("=" * 60)
    if criticals:
        print(f"  Priority: Fix {len(criticals)} Critical CVEs first.")
    elif highs:
        print(f"  Priority: Fix {len(highs)} High CVEs first.")
    else:
        print(f"  Priority: Review Medium CVEs.")
    print("=" * 60)
    print()

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: shieldops scan <image>")
        sys.exit(1)

    image = sys.argv[2] if sys.argv[1] == "scan" and len(sys.argv) >= 3 else sys.argv[1]

    try:
        data      = run_trivy(image)
        cves      = parse_cves(data)
        sec_score = score(cves)
        print_report(image, cves, sec_score)
    except KeyboardInterrupt:
        print("\n[shieldops] Cancelled.")
        sys.exit(0)