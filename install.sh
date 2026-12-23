#!/bin/bash

set -e

# ─────────────────────────────────────────────
#  ShieldOps v2.0 — One-command installer
#
#  curl -fsSL https://raw.githubusercontent.com/kchrllokesh321/ShieldOps/main/install.sh | bash
#
#  Flow:
#    1. Clone latest code from GitHub → /tmp/shieldops-build
#    2. Build Docker image locally (lokesh86186/shieldops:latest)
#    3. Setup Groq API key
#    4. Install `shieldops` CLI command
#    5. Cleanup /tmp/shieldops-build
#
#  Private image scanning:
#    Uses existing docker login credentials automatically.
#    Prompts to login if credentials missing.
#
#  This script installs the container scanner. It is not the update path
#  for the AI Agent Security module. That module updates only from a
#  signed release verified by `shieldops-agent release apply`.
# ─────────────────────────────────────────────

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

SCANNER_IMAGE="lokesh86186/shieldops:latest"
GITHUB_REPO="https://github.com/kchrllokesh321/ShieldOps.git"
GITHUB_RAW="https://raw.githubusercontent.com/kchrllokesh321/ShieldOps/main"
BUILD_DIR="/tmp/shieldops-build"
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

step()    { echo -e "\n${CYAN}${BOLD}[shieldops]${NC} $1"; }
success() { echo -e "${GREEN}${BOLD}  [✓]${NC} $1"; }
warn()    { echo -e "${YELLOW}${BOLD}  [!]${NC} $1"; }
fail()    { echo -e "${RED}${BOLD}  [✗]${NC} $1"; exit 1; }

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
    docker rmi "$SCANNER_IMAGE" 2>/dev/null || true
    success "Image removed"
  else
    warn "Image not found — skipping"
  fi

  step "Removing shieldops command..."
  detect_os
  if [ -f "$CMD_PATH" ]; then
    [[ "$OS_TYPE" == "windows" ]] && rm -f "$CMD_PATH" || sudo rm -f "$CMD_PATH"
    success "Command removed from $CMD_PATH"
  else
    warn "Command not found — skipping"
  fi

  step "Removing config and CVE cache (~/.shieldops)..."
  if [ -d "$HOME/.shieldops" ]; then
    rm -rf "$HOME/.shieldops"
    success "~/.shieldops removed"
  else
    warn "Nothing found — skipping"
  fi

  echo ""
  echo -e "${GREEN}${BOLD}  ShieldOps fully uninstalled!${NC}"
  echo -e "  Reinstall anytime:"
  echo -e "  ${CYAN}curl -fsSL ${GITHUB_RAW}/install.sh | bash${NC}"
  echo ""
  exit 0
}

# ─────────────────────────────────────────────
#  CHECKS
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

check_git() {
  step "Checking git..."
  if ! command -v git &>/dev/null; then
    fail "git is not installed. Install from https://git-scm.com and re-run."
  fi
  success "git found ($(git --version))"
}

# ─────────────────────────────────────────────
#  GROQ KEY SETUP
# ─────────────────────────────────────────────
setup_groq_key() {
  step "Setting up Groq API key..."

  # Already in shell environment
  if [ -n "$GROQ_API_KEY" ]; then
    success "GROQ_API_KEY found in environment"
    return
  fi

  # Previously saved by installer
  if [ -f "$HOME/.shieldops/config" ]; then
    # shellcheck source=/dev/null
    source "$HOME/.shieldops/config"
    if [ -n "$GROQ_API_KEY" ]; then
      success "GROQ_API_KEY loaded from ~/.shieldops/config"
      export GROQ_API_KEY
      return
    fi
  fi

  echo ""
  echo -e "  ${YELLOW}ShieldOps uses Groq for free, fast AI-powered CVE analysis.${NC}"
  echo -e "  ${YELLOW}Get your free API key in 30 seconds:${NC} ${CYAN}https://console.groq.com${NC}"
  echo ""
  read -p "  Paste your GROQ_API_KEY (or press Enter to skip): " INPUT_KEY
  echo ""

  if [ -n "$INPUT_KEY" ]; then
    mkdir -p "$HOME/.shieldops"
    echo "GROQ_API_KEY=\"$INPUT_KEY\"" > "$HOME/.shieldops/config"
    chmod 600 "$HOME/.shieldops/config"
    export GROQ_API_KEY="$INPUT_KEY"
    success "Key saved to ~/.shieldops/config (chmod 600)"
  else
    warn "Skipped. You can add it later:"
    warn "Re-run the installer OR: export GROQ_API_KEY=your_key"
    warn "Without it, use --offline flag for local-only scanning."
  fi
}

# ─────────────────────────────────────────────
#  BUILD DOCKER IMAGE FROM GITHUB
#  Clones → builds locally → cleans up
#  No Docker Hub dependency. Always latest code.
# ─────────────────────────────────────────────
build_image() {
  step "Cloning ShieldOps from GitHub..."

  # Wipe any stale build dir
  rm -rf "$BUILD_DIR"

  git clone --depth 1 --quiet "$GITHUB_REPO" "$BUILD_DIR" \
    || fail "Git clone failed. Check your internet connection."

  success "Cloned latest code → $BUILD_DIR"

  step "Building Docker image (lokesh86186/shieldops:latest)..."
  echo -e "  ${YELLOW}First build takes 1–3 mins (downloading Trivy + Python). Subsequent builds are cached and fast.${NC}"
  echo ""

  docker build \
    --tag "$SCANNER_IMAGE" \
    "$BUILD_DIR" \
    || fail "Docker build failed. Run: docker build $BUILD_DIR"

  success "Image built: $SCANNER_IMAGE"

  step "Cleaning up build directory..."
  rm -rf "$BUILD_DIR"
  success "Removed $BUILD_DIR"
}

# ─────────────────────────────────────────────
#  CREATE shieldops CLI COMMAND
#
#  Private image flow built into the command:
#    1. Image found locally          → scan immediately
#    2. Image not local              → auto-pull using existing docker credentials
#    3. Pull fails (auth error)      → detect registry, prompt docker login, retry
#    4. Pull fails (other error)     → show error and exit cleanly
# ─────────────────────────────────────────────
create_command() {
  step "Installing shieldops command → ${CMD_PATH}..."

  if [[ "$OS_TYPE" == "windows" ]]; then
    mkdir -p "$HOME/bin"
    WRITE_PATH="$HOME/bin/shieldops"
    USE_SUDO=false
  else
    WRITE_PATH="/tmp/shieldops-cmd"
    USE_SUDO=true
  fi

  # NOTE: single-quoted 'SHIELDOPS_CMD' heredoc — no variable expansion here.
  # Variables like $HOME, $OSTYPE, $GROQ_API_KEY are evaluated at RUNTIME
  # when the user runs `shieldops`, not at install time.
  cat > "$WRITE_PATH" << 'SHIELDOPS_CMD'
#!/bin/bash
# ShieldOps v2.0 — generated CLI command

# ── Load Groq key from saved config ──────────────────────────────────
if [ -z "$GROQ_API_KEY" ] && [ -f "$HOME/.shieldops/config" ]; then
  # shellcheck source=/dev/null
  source "$HOME/.shieldops/config"
fi

# ── Uninstall shortcut ────────────────────────────────────────────────
if [ "${1}" = "uninstall" ]; then
  curl -fsSL https://raw.githubusercontent.com/kchrllokesh321/ShieldOps/main/install.sh | bash -s -- --uninstall
  exit 0
fi

# ── Resolve image name from args ──────────────────────────────────────
# Handles both calling styles:
#   shieldops scan nginx:latest       (with subcommand)
#   shieldops nginx:latest            (shorthand)
IMAGE=""
if [ "${1}" = "scan" ]; then
  IMAGE="${2}"
elif [ "${1}" != "cache" ] && [ "${1}" != "version" ] && [ -n "${1}" ]; then
  IMAGE="${1}"
fi

# ── Private image handling ────────────────────────────────────────────
if [ -n "$IMAGE" ]; then

  if docker image inspect "$IMAGE" > /dev/null 2>&1; then
    # Image already pulled locally — scan immediately, no network needed
    echo -e "\033[0;32m[✓] Image found locally — scanning...\033[0m"

  else
    # Not local — try pulling with existing docker credentials
    echo -e "\033[1;33m[shieldops] '$IMAGE' not found locally — pulling...\033[0m"

    if docker pull "$IMAGE" 2>/tmp/.shieldops-pull-err; then
      echo -e "\033[0;32m[✓] Pulled successfully\033[0m"

    else
      PULL_ERR=$(cat /tmp/.shieldops-pull-err 2>/dev/null || echo "")
      rm -f /tmp/.shieldops-pull-err

      # ── Detect auth errors vs other errors ───────────────────────
      if echo "$PULL_ERR" | grep -qiE "unauthorized|access denied|authentication|not found|login required"; then
        echo ""
        echo -e "\033[1;33m[!] Private image — authentication required.\033[0m"
        echo ""

        # Smart registry detection:
        #   myregistry.io/org/app:tag  → myregistry.io
        #   org/app:tag                → (Docker Hub — no prefix)
        #   app:tag                    → (Docker Hub — no prefix)
        IMAGE_PARTS=$(echo "$IMAGE" | tr '/' '\n' | wc -l)
        FIRST_PART=$(echo "$IMAGE" | cut -d'/' -f1)

        if [[ "$IMAGE_PARTS" -ge 2 ]] && echo "$FIRST_PART" | grep -qE '\.|:'; then
          # Has a dot or colon in first segment = custom registry
          REGISTRY="$FIRST_PART"
          echo -e "  Registry detected: \033[0;36m$REGISTRY\033[0m"
          echo -e "  Login command:     \033[0;36mdocker login $REGISTRY\033[0m"
        else
          # Docker Hub
          REGISTRY=""
          echo -e "  Registry: \033[0;36mDocker Hub\033[0m"
          echo -e "  Login:    \033[0;36mdocker login\033[0m"
        fi

        echo ""
        read -p "  Login now? (y/n) " -n 1 -r
        echo ""

        if [[ $REPLY =~ ^[Yy]$ ]]; then
          if [ -n "$REGISTRY" ]; then
            docker login "$REGISTRY" || { echo -e "\033[0;31m[✗] Login failed.\033[0m"; exit 1; }
          else
            docker login || { echo -e "\033[0;31m[✗] Login failed.\033[0m"; exit 1; }
          fi

          # Retry pull after successful login
          echo -e "\n  Retrying pull..."
          docker pull "$IMAGE" || { echo -e "\033[0;31m[✗] Pull failed even after login. Check image name and permissions.\033[0m"; exit 1; }
          echo -e "\033[0;32m[✓] Pulled successfully\033[0m"
        else
          echo -e "\033[0;31m[✗] Scan cancelled. Login first then retry:\033[0m"
          [ -n "$REGISTRY" ] \
            && echo -e "  docker login $REGISTRY" \
            || echo -e "  docker login"
          echo -e "  shieldops scan $IMAGE"
          exit 1
        fi

      else
        # Not an auth error — network issue, bad tag, etc.
        echo -e "\033[0;31m[✗] Pull failed:\033[0m"
        echo "$PULL_ERR"
        echo ""
        echo -e "  Tips:"
        echo -e "  • Check image name spelling: \033[0;36m$IMAGE\033[0m"
        echo -e "  • Check internet connection"
        echo -e "  • For private images: docker login first"
        exit 1
      fi
    fi
  fi
fi

# ── Run ShieldOps scanner ─────────────────────────────────────────────
#
#  Mounts:
#    /var/run/docker.sock  — lets Trivy access local Docker images
#    ~/.shieldops          — persistent NVD CVE cache (speeds up repeat scans)
#    ~/.docker             — existing docker login credentials (read-only)
#                            enables Trivy to scan private images directly
#
#  Windows Git Bash fix:
#    Problem : Git Bash auto-converts /var/run/docker.sock
#              → C:\Program Files\Git\var\run\docker.sock  (Access denied)
#    Fix 1   : MSYS_NO_PATHCONV=1  — disables Git Bash path conversion
#    Fix 2   : //var (double slash) — Git Bash escape for absolute Unix paths
# ─────────────────────────────────────────────────────────────────────
if [[ "$OSTYPE" == "msys"* ]] || [[ "$OSTYPE" == "cygwin"* ]] || [[ "$OSTYPE" == "win"* ]]; then
  MSYS_NO_PATHCONV=1 docker run --rm \
    -v "//var/run/docker.sock:/var/run/docker.sock" \
    -v "$HOME/.shieldops:/root/.shieldops" \
    -v "$HOME/.docker:/root/.docker:ro" \
    -e GROQ_API_KEY="${GROQ_API_KEY:-}" \
    -e NVD_API_KEY="${NVD_API_KEY:-}" \
    --network host \
    lokesh86186/shieldops:latest "$@"
else
  docker run --rm \
    -v /var/run/docker.sock:/var/run/docker.sock \
    -v "$HOME/.shieldops":/root/.shieldops \
    -v "$HOME/.docker":/root/.docker:ro \
    -e GROQ_API_KEY="${GROQ_API_KEY:-}" \
    -e NVD_API_KEY="${NVD_API_KEY:-}" \
    --network host \
    lokesh86186/shieldops:latest "$@"
fi
SHIELDOPS_CMD

  if [ "$USE_SUDO" = true ]; then
    sudo mv "$WRITE_PATH" "$CMD_PATH"
    sudo chmod +x "$CMD_PATH"
  else
    chmod +x "$WRITE_PATH"
    # Ensure ~/bin is on PATH for Windows/Git Bash
    if ! echo "$PATH" | grep -q "$HOME/bin"; then
      export PATH="$HOME/bin:$PATH"
      # Persist it
      SHELL_RC="$HOME/.bashrc"
      [[ "$OSTYPE" == "darwin"* ]] && SHELL_RC="$HOME/.zshrc"
      if ! grep -q 'HOME/bin' "$SHELL_RC" 2>/dev/null; then
        echo 'export PATH="$HOME/bin:$PATH"' >> "$SHELL_RC"
        warn "Added ~/bin to PATH in $SHELL_RC — restart terminal or run: source $SHELL_RC"
      fi
    fi
  fi

  success "Command installed → $CMD_PATH"
}

# ─────────────────────────────────────────────
#  DONE
# ─────────────────────────────────────────────
print_done() {
  echo ""
  echo -e "${GREEN}${BOLD}  ══════════════════════════════════════════════════════${NC}"
  echo -e "${GREEN}${BOLD}    ShieldOps v${VERSION} — ready!${NC}"
  echo -e "${GREEN}${BOLD}  ══════════════════════════════════════════════════════${NC}"
  echo ""
  echo -e "  ${BOLD}AI engine  :${NC} ${CYAN}Groq — llama-3.1-8b-instant (free)${NC}"
  echo -e "  ${BOLD}Built from :${NC} ${CYAN}${GITHUB_REPO}${NC}"
  echo -e "  ${BOLD}Privacy    :${NC} Container layers stay local."
  echo -e "               Only public CVE IDs are sent to Groq."
  echo ""
  echo -e "  ${BOLD}── Scanning ────────────────────────────────────────${NC}"
  echo -e "  ${CYAN}shieldops scan nginx:latest${NC}                    # public"
  echo -e "  ${CYAN}shieldops scan myorg/private-app:v2${NC}            # private (uses docker login)"
  echo -e "  ${CYAN}shieldops scan nginx:latest --severity CRITICAL${NC} # filter severity"
  echo -e "  ${CYAN}shieldops scan nginx:latest --top 5${NC}            # top 5 CVEs only"
  echo -e "  ${CYAN}shieldops scan nginx:latest --offline${NC}          # no AI, fully local"
  echo -e "  ${CYAN}shieldops scan nginx:latest --json${NC}             # CI/CD JSON output"
  echo ""
  echo -e "  ${BOLD}── Cache ───────────────────────────────────────────${NC}"
  echo -e "  ${CYAN}shieldops cache stats${NC}                          # NVD cache info"
  echo -e "  ${CYAN}shieldops cache clear${NC}                          # clear cache"
  echo ""
  echo -e "  ${BOLD}── Other ───────────────────────────────────────────${NC}"
  echo -e "  ${CYAN}shieldops version${NC}"
  echo -e "  ${CYAN}shieldops uninstall${NC}"
  echo ""

  if [ -z "$GROQ_API_KEY" ]; then
    echo -e "  ${YELLOW}⚠  AI analysis is disabled (no Groq key set).${NC}"
    echo -e "  ${YELLOW}   Get free key : https://console.groq.com${NC}"
    echo -e "  ${YELLOW}   Then run     : export GROQ_API_KEY=your_key${NC}"
    echo -e "  ${YELLOW}   Or re-run this installer to save it permanently.${NC}"
    echo ""
  fi

  echo -e "  ${YELLOW}  ♥ Scan engine: Trivy by Aqua Security (open source)${NC}"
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
check_git
setup_groq_key
build_image
create_command
print_done