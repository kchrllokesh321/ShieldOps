#!/bin/bash

set -e

# ─────────────────────────────────────────────
#  ShieldOps — One-command installer
#  Works on: Linux, macOS, Windows (Git Bash)
#  GitHub: https://github.com/kchrllokesh321/ShieldOps
# ─────────────────────────────────────────────

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

OLLAMA_CONTAINER="shieldops-ollama"
OLLAMA_MODEL="qwen3.5:4b"
SHIELDOPS_IMAGE="shieldops/shieldops:latest"
OLLAMA_VOLUME="shieldops-models"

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
  echo -e "  ${BOLD}AI-powered DevSecOps platform.${NC}"
  echo -e "  ${CYAN}Scan. Explain. Fix. Enforce.${NC}"
  echo ""
}

step() {
  echo -e "${CYAN}${BOLD}[shieldops]${NC} $1"
}

success() {
  echo -e "${GREEN}${BOLD}[✓]${NC} $1"
}

warn() {
  echo -e "${YELLOW}${BOLD}[!]${NC} $1"
}

fail() {
  echo -e "${RED}${BOLD}[✗]${NC} $1"
  exit 1
}

# ── Check Docker is installed and running ──
check_docker() {
  step "Checking Docker..."
  if ! command -v docker &>/dev/null; then
    fail "Docker is not installed. Install it from https://docker.com and re-run this script."
  fi
  if ! docker info &>/dev/null; then
    fail "Docker is not running. Start Docker Desktop and re-run this script."
  fi
  success "Docker is running"
}

# ── Start Ollama container ──
start_ollama() {
  step "Setting up Ollama (local AI engine)..."

  if docker ps --format '{{.Names}}' | grep -q "^${OLLAMA_CONTAINER}$"; then
    success "Ollama already running"
  else
    if docker ps -a --format '{{.Names}}' | grep -q "^${OLLAMA_CONTAINER}$"; then
      step "Restarting existing Ollama container..."
      docker start $OLLAMA_CONTAINER
    else
      step "Starting Ollama container..."
      docker run -d \
        --name $OLLAMA_CONTAINER \
        -v $OLLAMA_VOLUME:/root/.ollama \
        -p 11434:11434 \
        --restart unless-stopped \
        ollama/ollama
    fi
    sleep 3
    success "Ollama started"
  fi
}

# ── Pull AI model ──
pull_model() {
  step "Checking AI model (${OLLAMA_MODEL})..."

  if docker exec $OLLAMA_CONTAINER ollama list 2>/dev/null | grep -q "qwen3.5"; then
    success "Model ${OLLAMA_MODEL} already downloaded"
  else
    step "Downloading ${OLLAMA_MODEL} — this takes 3-5 min on first install..."
    echo -e "  ${YELLOW}Approx size: 2.5GB — please wait${NC}"
    docker exec $OLLAMA_CONTAINER ollama pull $OLLAMA_MODEL
    success "Model downloaded"
  fi
}

# ── Pull ShieldOps scanner image ──
pull_scanner() {
  step "Pulling ShieldOps scanner..."
  docker pull $SHIELDOPS_IMAGE
  success "ShieldOps ready"
}

# ── Create shieldops wrapper command ──
create_command() {
  step "Creating shieldops command..."

  WRAPPER_CONTENT='#!/bin/bash
docker run --rm \
  --network host \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$(pwd)/trivy-output:/output" \
  shieldops/shieldops:latest "$@"'

  # Linux / macOS
  if [[ "$OSTYPE" == "linux-gnu"* ]] || [[ "$OSTYPE" == "darwin"* ]]; then
    echo "$WRAPPER_CONTENT" | sudo tee /usr/local/bin/shieldops > /dev/null
    sudo chmod +x /usr/local/bin/shieldops
    success "Command installed: shieldops scan <image>"

  # Windows Git Bash
  elif [[ "$OSTYPE" == "msys"* ]] || [[ "$OSTYPE" == "cygwin"* ]]; then
    mkdir -p "$HOME/bin"
    echo "$WRAPPER_CONTENT" > "$HOME/bin/shieldops"
    chmod +x "$HOME/bin/shieldops"
    warn "On Windows, run scans with:"
    echo ""
    echo -e "  ${CYAN}docker run --rm --network host -v /var/run/docker.sock:/var/run/docker.sock shieldops/shieldops:latest scan <image>${NC}"
  fi
}

# ── Print final instructions ──
print_done() {
  echo ""
  echo -e "${GREEN}${BOLD}══════════════════════════════════════════════${NC}"
  echo -e "${GREEN}${BOLD}  ShieldOps installed successfully!${NC}"
  echo -e "${GREEN}${BOLD}══════════════════════════════════════════════${NC}"
  echo ""
  echo -e "  ${BOLD}Run your first scan:${NC}"
  echo -e "  ${CYAN}shieldops scan alpine/ollama${NC}"
  echo ""
  echo -e "  ${BOLD}Scan any image:${NC}"
  echo -e "  ${CYAN}shieldops scan nginx:latest${NC}"
  echo -e "  ${CYAN}shieldops scan node:20${NC}"
  echo -e "  ${CYAN}shieldops scan your-org/your-image:tag${NC}"
  echo ""
  echo -e "  ${BOLD}GitHub:${NC} https://github.com/kchrllokesh321/ShieldOps"
  echo ""
}

# ── Main ──
print_banner
check_docker
start_ollama
pull_model
pull_scanner
create_command
print_done