#!/bin/bash

set -e

# ─────────────────────────────────────────────
#  ShieldOps v2.0 — One-command installer
#  GitHub: https://github.com/kchrllokesh321/ShieldOps
#
#  What this installs:
#    • ShieldOps scanner (Docker image)
#    • `shieldops` CLI command
#
#  What it does NOT install:
#    • Ollama (removed — AI runs via Groq API)
#    • Any local AI model (no 2-4GB downloads)
# ─────────────────────────────────────────────

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

SCANNER_IMAGE="lokesh86186/shieldops:latest"
VERSION="2.0.0"

print_banner() {
  echo ""
  echo -e "${CYAN}${BOLD}"
  echo "  ███████╗██╗  ██╗██╗███████╗██╗      ██████╗  ██████╗ ██████╗ ███████╗"
  echo "  ██╔════╝██║  ██║██║██╔════╝██║      ██╔══██╗██╔═══██╗██╔══██╗██╔════╝"
  echo "  ███████╗███████║██║█████╗  ██║      ██║  ██║██║   ██║██████╔╝███████╗"
  echo "  ╚════██║██╔══██║██║██╔══╝  ██║      ██║  ██║██║   ██║██╔═══╝ ╚════██║"
  echo "  ███████║██║  ██║██║███████╗███████╗ ██████╔╝╚██████╔╝██║     ███████║"
  echo "  ╚══════╝╚═╝  ╚═╝╚═╝╚══════╝╚══════╝ ╚═════╝  ╚═════╝ ╚═╝     ╚══════╝"
  echo -e "${NC}"
  echo -e "  ${BOLD}v${VERSION}  —  AI-powered container security scanner${NC}"
  echo -e "  ${CYAN}Scan. Explain. Fix. Enforce.${NC}"
  echo -e "  ${CYAN}Powered by Trivy + Groq (llama-3.1-8b) + NVD${NC}"
  echo ""
}

step()    { echo -e "${CYAN}${BOLD}[shieldops]${NC} $1"; }
success() { echo -e "${GREEN}${BOLD}[✓]${NC} $1"; }
warn()    { echo -e "${YELLOW}${BOLD}[!]${NC} $1"; }
fail()    { echo -e "${RED}${BOLD}[✗]${NC} $1"; exit 1; }

# ─────────────────────────────────────────────
#  OS DETECTION
# ─────────────────────────────────────────────
detect_os() {
  if [[ "$OSTYPE" == "msys"* ]] || [[ "$OSTYPE" == "cygwin"* ]] || [[ "$OSTYPE" == "win"* ]]; then
    OS_TYPE="windows"
    CMD_PATH="$HOME/bin/shieldops"
  elif [[ "$OSTYPE" == "darwin"* ]]; then
    OS_TYPE="mac"
    CMD_PATH="/usr/local/bin/shieldops"
  else
    OS_TYPE="linux"
    CMD_PATH="/usr/local/bin/shieldops"
  fi
}

# ─────────────────────────────────────────────
#  UNINSTALL
# ─────────────────────────────────────────────
uninstall() {
  print_banner
  echo -e "${YELLOW}${BOLD}  Uninstalling ShieldOps v${VERSION}...${NC}"
  echo ""

  step "Removing scanner image..."
  if docker images --format '{{.Repository}}:{{.Tag}}' | grep -q "lokesh86186/shieldops"; then
    docker rmi $SCANNER_IMAGE 2>/dev/null || true
    success "Removed"
  else
    warn "Not found — skipping"
  fi

  step "Removing shieldops command..."
  detect_os
  if [ -f "$CMD_PATH" ]; then
    [[ "$OS_TYPE" == "windows" ]] && rm -f "$CMD_PATH" || sudo rm -f "$CMD_PATH"
    success "Removed"
  else
    warn "Not found — skipping"
  fi

  step "Removing local CVE cache..."
  if [ -d "$HOME/.shieldops" ]; then
    rm -rf "$HOME/.shieldops"
    success "Cache cleared"
  else
    warn "No cache found — skipping"
  fi

  echo ""
  echo -e "${GREEN}${BOLD}  ShieldOps fully uninstalled!${NC}"
  echo -e "  Reinstall anytime:"
  echo -e "  ${CYAN}curl -fsSL https://raw.githubusercontent.com/kchrllokesh321/ShieldOps/main/install.sh | bash${NC}"
  echo ""
  exit 0
}

# ─────────────────────────────────────────────
#  GROQ KEY SETUP
# ─────────────────────────────────────────────
setup_groq_key() {
  step "Checking Groq API key..."

  # Already in environment
  if [ -n "$GROQ_API_KEY" ]; then
    success "GROQ_API_KEY found in environment"
    return
  fi

  # Already saved from a previous install
  if [ -f "$HOME/.shieldops/config" ]; then
    source "$HOME/.shieldops/config"
    if [ -n "$GROQ_API_KEY" ]; then
      success "GROQ_API_KEY loaded from ~/.shieldops/config"
      export GROQ_API_KEY
      return
    fi
  fi

  echo ""
  echo -e "  ${YELLOW}ShieldOps uses Groq for free, fast AI analysis.${NC}"
  echo -e "  ${YELLOW}Get your free key (takes 30 seconds):${NC}"
  echo -e "  ${CYAN}https://console.groq.com${NC}"
  echo ""
  read -p "  Paste your GROQ_API_KEY here (or press Enter to skip): " INPUT_KEY
  echo ""

  if [ -n "$INPUT_KEY" ]; then
    mkdir -p "$HOME/.shieldops"
    echo "GROQ_API_KEY=\"$INPUT_KEY\"" > "$HOME/.shieldops/config"
    chmod 600 "$HOME/.shieldops/config"
    export GROQ_API_KEY="$INPUT_KEY"
    success "Groq API key saved to ~/.shieldops/config"
  else
    warn "Skipped — AI analysis disabled. Set GROQ_API_KEY later to enable it."
    warn "You can still scan with: shieldops scan <image> --offline"
  fi
}

# ─────────────────────────────────────────────
#  DOCKER CHECK
# ─────────────────────────────────────────────
check_docker() {
  step "Checking Docker..."
  if ! command -v docker &>/dev/null; then
    fail "Docker not installed. Get it from https://docker.com"
  fi
  if ! docker info &>/dev/null; then
    fail "Docker is not running. Start Docker Desktop and re-run."
  fi
  success "Docker is running (OS: $OS_TYPE)"
}

# ─────────────────────────────────────────────
#  PULL SCANNER IMAGE
# ─────────────────────────────────────────────
pull_scanner() {
  step "Pulling ShieldOps scanner image..."
  if docker images --format '{{.Repository}}:{{.Tag}}' | grep -q "lokesh86186/shieldops:latest"; then
    step "Image found locally — checking for updates..."
    docker pull $SCANNER_IMAGE
    success "Scanner up to date"
  else
    step "Downloading ShieldOps (first install)..."
    docker pull $SCANNER_IMAGE
    success "Scanner ready"
  fi
}

# ─────────────────────────────────────────────
#  CREATE shieldops COMMAND
# ─────────────────────────────────────────────
create_command() {
  step "Installing shieldops command to ${CMD_PATH}..."

  # Load key from config if available (for embedding in the command)
  SAVED_KEY="${GROQ_API_KEY:-}"

  if [[ "$OS_TYPE" == "windows" ]]; then
    mkdir -p "$HOME/bin"
    WRITE_PATH="$HOME/bin/shieldops"
    WRITE_CMD="cat > \"$WRITE_PATH\""
    USE_SUDO=false
  else
    WRITE_PATH="/tmp/shieldops-cmd"
    USE_SUDO=true
  fi

  cat > "$WRITE_PATH" << SHIELDOPS_CMD
#!/bin/bash
# ShieldOps v${VERSION} — generated by installer

# Load saved Groq key if not already in environment
if [ -z "\$GROQ_API_KEY" ] && [ -f "\$HOME/.shieldops/config" ]; then
  source "\$HOME/.shieldops/config"
fi

# Handle uninstall shortcut
if [ "\${1}" = "uninstall" ]; then
  curl -fsSL https://raw.githubusercontent.com/kchrllokesh321/ShieldOps/main/install.sh | bash -s -- --uninstall
  exit 0
fi

# Resolve image argument
IMAGE=""
if [ "\${1}" = "scan" ]; then
  IMAGE="\${2}"
elif [ "\${1}" != "cache" ] && [ "\${1}" != "version" ] && [ -n "\${1}" ]; then
  IMAGE="\${1}"
fi

# Offer to pull image if not found locally
if [ -n "\$IMAGE" ]; then
  if ! docker image inspect "\$IMAGE" > /dev/null 2>&1; then
    echo -e "\033[1;33m[!] Image '\$IMAGE' not found locally.\033[0m"
    read -p "    Pull it now? (y/n) " -n 1 -r
    echo
    if [[ \$REPLY =~ ^[Yy]\$ ]]; then
      echo "  Pulling \$IMAGE..."
      docker pull "\$IMAGE" || exit 1
    else
      echo -e "\033[0;31m[✗] Scan cancelled.\033[0m"
      exit 1
    fi
  fi
fi

# Mount Docker socket (for Trivy to scan local images)
# Mount ~/.shieldops for persistent NVD cache
# Pass GROQ_API_KEY and NVD_API_KEY via -e flags (never hardcoded in image)
docker run --rm \\
  -v /var/run/docker.sock:/var/run/docker.sock \\
  -v "\$HOME/.shieldops":/root/.shieldops \\
  -v "\$HOME/.docker":/root/.docker:ro \\
  -e GROQ_API_KEY="\${GROQ_API_KEY:-}" \\
  -e NVD_API_KEY="\${NVD_API_KEY:-}" \\
  --network host \\
  lokesh86186/shieldops:latest "\$@"
SHIELDOPS_CMD

  if [ "$USE_SUDO" = true ]; then
    sudo mv "$WRITE_PATH" "$CMD_PATH"
    sudo chmod +x "$CMD_PATH"
  else
    chmod +x "$WRITE_PATH"
    export PATH="$HOME/bin:$PATH"
  fi

  success "shieldops command installed → ${CMD_PATH}"
}

# ─────────────────────────────────────────────
#  DONE
# ─────────────────────────────────────────────
print_done() {
  echo ""
  echo -e "${GREEN}${BOLD}══════════════════════════════════════════════════════${NC}"
  echo -e "${GREEN}${BOLD}  ShieldOps v${VERSION} installed!${NC}"
  echo -e "${GREEN}${BOLD}══════════════════════════════════════════════════════${NC}"
  echo ""
  echo -e "  ${BOLD}AI engine :${NC} ${CYAN}Groq — llama-3.1-8b-instant (free, fast)${NC}"
  echo -e "  ${BOLD}Privacy   :${NC} Container layers stay local."
  echo -e "              Only public CVE IDs sent to Groq."
  echo ""
  echo -e "  ${BOLD}Quick start:${NC}"
  echo -e "  ${CYAN}shieldops scan nginx:latest${NC}"
  echo -e "  ${CYAN}shieldops scan nginx:latest --severity CRITICAL${NC}"
  echo -e "  ${CYAN}shieldops scan nginx:latest --top 5${NC}"
  echo -e "  ${CYAN}shieldops scan nginx:latest --offline${NC}   # no AI, fully local"
  echo -e "  ${CYAN}shieldops scan nginx:latest --json${NC}      # CI/CD output"
  echo -e "  ${CYAN}shieldops cache stats${NC}                   # view CVE cache"
  echo -e "  ${CYAN}shieldops cache clear${NC}                   # clear CVE cache"
  echo ""

  if [ -z "$GROQ_API_KEY" ]; then
    echo -e "  ${YELLOW}⚠  No Groq key set — AI analysis is disabled.${NC}"
    echo -e "  ${YELLOW}   Get a free key: https://console.groq.com${NC}"
    echo -e "  ${YELLOW}   Then run: export GROQ_API_KEY=your_key${NC}"
    echo -e "  ${YELLOW}   Or re-run this installer to save it permanently.${NC}"
    echo ""
  fi

  echo -e "  ${BOLD}Uninstall  :${NC} ${CYAN}shieldops uninstall${NC}"
  echo -e "  ${BOLD}GitHub     :${NC} https://github.com/kchrllokesh321/ShieldOps"
  echo ""
  echo -e "  ${YELLOW}♥ Scan engine powered by Trivy (Aqua Security — open source).${NC}"
  echo ""
}

# ─────────────────────────────────────────────
#  ENTRYPOINT
# ─────────────────────────────────────────────
if [[ "$1" == "--uninstall" ]] || [[ "$1" == "uninstall" ]]; then
  detect_os
  uninstall
fi

print_banner
detect_os
check_docker
setup_groq_key
pull_scanner
create_command
print_done