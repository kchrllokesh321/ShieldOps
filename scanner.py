import subprocess
import json
import sys
import os
import requests

SCORER_MODEL    = "qwen2.5:0.5b"
EXPLAINER_MODEL = "qwen3.5:0.8b"

OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "localhost")
OLLAMA_URL  = f"http://{OLLAMA_HOST}:11434/api/generate"

# ── Trivy scan ──
def run_trivy(image):
    print(f"[shieldops] Scanning {image} with Trivy...", flush=True)
    result = subprocess.run([
        "trivy", "image",
        "--format", "json",
        "--quiet",
        "--timeout", "5m",
        image
    ], capture_output=True, text=True)

    if not result.stdout.strip():
        print(f"[!] Trivy error: {result.stderr[:300]}")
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
                "desc":     vuln.get("Description", "")[:250]
            })
    return cves

# ── Score ──
def score(cves):
    weights = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1}
    penalty = sum(weights.get(c["severity"], 0) for c in cves)
    return max(0, 100 - penalty)

# ── Stream AI response token by token ──
def ask_ollama_stream(prompt):
    try:
        resp = requests.post(OLLAMA_URL, json={
            "model": EXPLAINER_MODEL,
            "prompt": prompt,
            "stream": True
        }, timeout=90, stream=True)

        for line in resp.iter_lines():
            if line:
                try:
                    chunk = json.loads(line)
                    token = chunk.get("response", "")
                    print(token, end="", flush=True)
                    if chunk.get("done"):
                        break
                except Exception:
                    continue
        print()

    except requests.exceptions.Timeout:
        print("[timed out — Ollama busy]")
    except KeyboardInterrupt:
        print("\n[scan interrupted by user]")
        sys.exit(0)
    except Exception as e:
        print(f"[AI unavailable: {e}]")

# ── Explain one CVE ──
def explain_cve(cve):
    prompt = (
        f"CVE: {cve['id']} in package {cve['pkg']}.\n"
        f"Description: {cve['desc']}\n\n"
        f"In 2 short sentences: what can an attacker do? "
        f"Then 1 sentence: what is the exact fix?"
    )
    ask_ollama_stream(prompt)

# ── Print section of CVEs with AI ──
def print_section(label, cves, explain_count):
    total = len(cves)
    show  = min(explain_count, total)

    print(f"[{label} — {total} found, {show} explained]\n")
    for cve in cves[:show]:
        print(f"  CVE : {cve['id']}")
        print(f"  Pkg : {cve['pkg']}")
        print(f"  Fix : {cve['fixed']}")
        print(f"  AI  : ", end="", flush=True)
        explain_cve(cve)
        print()

    if total > show:
        extra_ids = ", ".join(c['id'] for c in cves[show:show+5])
        more = total - show
        suffix = f" and {more - 5} more..." if more > 5 else ""
        print(f"  + {more} more {label}: {extra_ids}{suffix}\n")

# ── List Low CVEs (no AI needed) ──
def print_low_section(lows):
    total = len(lows)
    print(f"[LOW — {total} found — no AI needed for low risk]\n")
    for cve in lows[:8]:
        print(f"  {cve['id']} | {cve['pkg']} | fix: {cve['fixed']}")
    if total > 8:
        print(f"  + {total - 8} more Low severity CVEs")
    print()

# ── Full report ──
def print_report(image, cves, security_score):
    criticals = [c for c in cves if c["severity"] == "CRITICAL"]
    highs     = [c for c in cves if c["severity"] == "HIGH"]
    mediums   = [c for c in cves if c["severity"] == "MEDIUM"]
    lows      = [c for c in cves if c["severity"] == "LOW"]

    status = "GOOD" if security_score >= 70 else "NEEDS ATTENTION"

    # Print full summary instantly — before any AI calls
    print()
    print("=" * 60)
    print(f"  ShieldOps Security Report")
    print(f"  Image  : {image}")
    print(f"  Score  : {security_score}/100  [{status}]")
    print(f"  AI     : {EXPLAINER_MODEL} (streaming)")
    print("=" * 60)
    print(f"  CRITICAL : {len(criticals)}")
    print(f"  HIGH     : {len(highs)}")
    print(f"  MEDIUM   : {len(mediums)}")
    print(f"  LOW      : {len(lows)}")
    print("=" * 60)
    print()

    if not cves:
        print("  No vulnerabilities found — image is clean!")
        return

    # AI explains top N per severity — capped to keep it fast
    # More CVEs = fewer explained per group to avoid timeout
    total = len(cves)
    if total > 500:
        # Very large image like node:20 — explain only top 1 per group
        c_count, h_count, m_count = 1, 1, 1
    elif total > 100:
        # Medium-large image
        c_count, h_count, m_count = 2, 2, 1
    else:
        # Normal image
        c_count, h_count, m_count = 3, 3, 2

    print(f"[shieldops] AI explaining top vulnerabilities (streaming)...\n")

    if criticals:
        print_section("CRITICAL", criticals, c_count)

    if highs:
        print_section("HIGH", highs, h_count)

    if mediums:
        print_section("MEDIUM", mediums, m_count)

    if lows:
        print_low_section(lows)

    print("=" * 60)
    print(f"  Scan complete.")
    if criticals:
        print(f"  Action: Fix {len(criticals)} Critical CVEs first.")
    elif highs:
        print(f"  Action: Fix {len(highs)} High CVEs first.")
    print("=" * 60)
    print()

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: shieldops scan <image>")
        print("Example: shieldops scan nginx:latest")
        sys.exit(1)

    if sys.argv[1] == "scan" and len(sys.argv) >= 3:
        image = sys.argv[2]
    else:
        image = sys.argv[1]

    try:
        # Step 1 — Trivy scans fast (seconds)
        data      = run_trivy(image)
        cves      = parse_cves(data)
        sec_score = score(cves)

        # Step 2 — Print report + stream AI immediately
        print_report(image, cves, sec_score)

    except KeyboardInterrupt:
        print("\n\n[shieldops] Scan cancelled by user.")
        sys.exit(0)