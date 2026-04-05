#!/bin/bash

set -e

# ─────────────────────────────────────────────
#  ShieldOps — One-command installer
#  GitHub: https://github.com/kchrllokesh321/ShieldOps
# ─────────────────────────────────────────────

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

OLLAMA_CONTAINER="shieldops-ollama"
OLLAMA_VOLUME="shieldops-models"
MODEL="qwen2.5:0.5b"
SCANNER_IMAGE="shieldops/shieldops:latest"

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
  echo -e "  ${BOLD}AI-powered DevSecOps platform — inspired by NemoClaw${NC}"
  echo -e "  ${CYAN}Scan. Explain. Fix. Enforce.${NC}"
  echo ""
}

step()    { echo -e "${CYAN}${BOLD}[shieldops]${NC} $1"; }
success() { echo -e "${GREEN}${BOLD}[✓]${NC} $1"; }
warn()    { echo -e "${YELLOW}${BOLD}[!]${NC} $1"; }
fail()    { echo -e "${RED}${BOLD}[✗]${NC} $1"; exit 1; }

detect_os() {
  if [[ "$OSTYPE" == "msys"* ]] || [[ "$OSTYPE" == "cygwin"* ]] || [[ "$OSTYPE" == "win"* ]]; then
    OS_TYPE="windows"
    CMD_PATH="$HOME/bin/shieldops"
    OLLAMA_HOST="host.docker.internal"
  elif [[ "$OSTYPE" == "darwin"* ]]; then
    OS_TYPE="mac"
    CMD_PATH="/usr/local/bin/shieldops"
    OLLAMA_HOST="host.docker.internal"
  else
    OS_TYPE="linux"
    CMD_PATH="/usr/local/bin/shieldops"
    OLLAMA_HOST="172.17.0.1"
  fi
}

uninstall() {
  print_banner
  echo -e "${YELLOW}${BOLD}  Uninstalling ShieldOps...${NC}"
  echo ""

  step "Removing Ollama container..."
  if docker ps -a --format '{{.Names}}' | grep -q "^${OLLAMA_CONTAINER}$"; then
    docker rm -f $OLLAMA_CONTAINER
    success "Ollama container removed"
  else
    warn "Not found — skipping"
  fi

  step "Removing AI model volume..."
  if docker volume ls --format '{{.Name}}' | grep -q "^${OLLAMA_VOLUME}$"; then
    docker volume rm $OLLAMA_VOLUME
    success "Model volume removed"
  else
    warn "Not found — skipping"
  fi

  step "Removing ShieldOps scanner image..."
  if docker images --format '{{.Repository}}:{{.Tag}}' | grep -q "shieldops/shieldops:latest"; then
    docker rmi $SCANNER_IMAGE 2>/dev/null || true
    success "Scanner image removed"
  else
    warn "Not found — skipping"
  fi

  step "Removing shieldops command..."
  detect_os
  if [ -f "$CMD_PATH" ]; then
    [[ "$OS_TYPE" == "windows" ]] && rm -f "$CMD_PATH" || sudo rm -f "$CMD_PATH"
    success "Command removed"
  else
    warn "Not found — skipping"
  fi

  echo ""
  echo -e "${GREEN}${BOLD}══════════════════════════════════════════════════════${NC}"
  echo -e "${GREEN}${BOLD}  ShieldOps fully uninstalled!${NC}"
  echo -e "${GREEN}${BOLD}══════════════════════════════════════════════════════${NC}"
  echo ""
  echo -e "  Reinstall anytime:"
  echo -e "  ${CYAN}curl -fsSL https://raw.githubusercontent.com/kchrllokesh321/ShieldOps/main/install.sh | bash${NC}"
  echo ""
  exit 0
}

check_docker() {
  step "Checking Docker..."
  if ! command -v docker &>/dev/null; then
    fail "Docker not installed. Get it from https://docker.com"
  fi
  if ! docker info &>/dev/null; then
    fail "Docker not running. Start Docker Desktop and re-run."
  fi
  success "Docker is running (OS: $OS_TYPE)"
}

check_port() {
  step "Checking port 11434..."
  EXISTING=$(docker ps --format '{{.Names}} {{.Ports}}' | grep "11434" | awk '{print $1}' | head -1)
  if [ -n "$EXISTING" ]; then
    if [ "$EXISTING" = "$OLLAMA_CONTAINER" ]; then
      success "Port 11434 used by our Ollama — reusing"
    else
      warn "Port 11434 used by: $EXISTING — stopping it"
      docker stop $EXISTING
      sleep 2
      success "Port freed"
    fi
  else
    success "Port 11434 is free"
  fi
}

start_ollama() {
  step "Setting up Ollama..."

  if docker ps --format '{{.Names}}' | grep -q "^${OLLAMA_CONTAINER}$"; then
    success "Ollama already running"
    return
  fi

  if docker ps -a --format '{{.Names}}' | grep -q "^${OLLAMA_CONTAINER}$"; then
    docker rm -f $OLLAMA_CONTAINER 2>/dev/null || true
  fi

  if docker volume ls --format '{{.Name}}' | grep -q "^${OLLAMA_VOLUME}$"; then
    docker volume rm $OLLAMA_VOLUME 2>/dev/null || true
  fi

  docker run -d \
    --name $OLLAMA_CONTAINER \
    -v $OLLAMA_VOLUME:/root/.ollama \
    -p 11434:11434 \
    --restart unless-stopped \
    ollama/ollama

  step "Waiting for Ollama to be ready..."
  sleep 5

  for i in $(seq 1 15); do
    if docker exec $OLLAMA_CONTAINER ollama list &>/dev/null; then
      success "Ollama started"
      return
    fi
    sleep 2
  done
  fail "Ollama failed to start. Check: docker logs $OLLAMA_CONTAINER"
}

pull_model() {
  step "Checking AI model (${MODEL} — 398MB)..."
  if docker exec $OLLAMA_CONTAINER ollama list 2>/dev/null | grep -q "qwen2.5:0.5b"; then
    success "Model already downloaded"
  else
    step "Downloading ${MODEL}..."
    docker exec $OLLAMA_CONTAINER ollama pull $MODEL
    success "Model ready"
  fi
}

build_scanner() {
  step "Setting up ShieldOps scanner..."
  if docker images --format '{{.Repository}}:{{.Tag}}' | grep -q "shieldops/shieldops:latest"; then
    success "Scanner already built"
  else
    step "Building from GitHub..."
    rm -rf /tmp/shieldops-build
    git clone https://github.com/kchrllokesh321/ShieldOps.git /tmp/shieldops-build
    docker build -t shieldops/shieldops:latest /tmp/shieldops-build
    rm -rf /tmp/shieldops-build
    success "Scanner built"
  fi
}

create_command() {
  step "Creating shieldops command..."

  if [[ "$OS_TYPE" == "windows" ]]; then
    mkdir -p "$HOME/bin"
    cat > "$HOME/bin/shieldops" << WINCMD
#!/bin/bash
if [ "\${1}" = "uninstall" ]; then
  curl -fsSL https://raw.githubusercontent.com/kchrllokesh321/ShieldOps/main/install.sh | bash -s -- --uninstall
  exit 0
fi
docker run --rm \\
  -v //var/run/docker.sock:/var/run/docker.sock \\
  -v /c/Users/\$USERNAME/.docker:/root/.docker:ro \\
  -e OLLAMA_HOST=host.docker.internal \\
  --network host \\
  shieldops/shieldops:latest "\$@"
WINCMD
    chmod +x "$HOME/bin/shieldops"
    export PATH="$HOME/bin:$PATH"
    success "Command installed → shieldops scan <image>"
    warn "To make permanent: echo 'export PATH=\$HOME/bin:\$PATH' >> ~/.bashrc && source ~/.bashrc"

  else
    cat > /tmp/shieldops-cmd << LINCMD
#!/bin/bash
if [ "\${1}" = "uninstall" ]; then
  curl -fsSL https://raw.githubusercontent.com/kchrllokesh321/ShieldOps/main/install.sh | bash -s -- --uninstall
  exit 0
fi
docker run --rm \\
  -v /var/run/docker.sock:/var/run/docker.sock \\
  -v \$HOME/.docker:/root/.docker:ro \\
  -e OLLAMA_HOST=${OLLAMA_HOST} \\
  --network host \\
  shieldops/shieldops:latest "\$@"
LINCMD
    sudo mv /tmp/shieldops-cmd $CMD_PATH
    sudo chmod +x $CMD_PATH
    success "Command installed → shieldops scan <image>"
  fi
}

print_done() {
  echo ""
  echo -e "${GREEN}${BOLD}══════════════════════════════════════════════════════${NC}"
  echo -e "${GREEN}${BOLD}  ShieldOps installed successfully!${NC}"
  echo -e "${GREEN}${BOLD}══════════════════════════════════════════════════════${NC}"
  echo ""
  echo -e "  ${BOLD}AI model:${NC}  ${CYAN}qwen2.5:0.5b${NC}  (398MB — fast and lightweight)"
  echo ""
  echo -e "  ${BOLD}Scan an image:${NC}"
  echo -e "  ${CYAN}shieldops scan alpine/ollama${NC}"
  echo -e "  ${CYAN}shieldops scan nginx:latest${NC}"
  echo -e "  ${CYAN}shieldops scan node:20${NC}"
  echo ""
  echo -e "  ${BOLD}Uninstall everything:${NC}"
  echo -e "  ${CYAN}shieldops uninstall${NC}"
  echo ""
  if [[ "$OS_TYPE" == "windows" ]]; then
    echo -e "  ${BOLD}Windows fallback:${NC}"
    echo -e "  ${CYAN}docker run --rm -v //var/run/docker.sock:/var/run/docker.sock -e OLLAMA_HOST=host.docker.internal --network host shieldops/shieldops:latest scan alpine/ollama${NC}"
    echo ""
  fi
  echo -e "  ${BOLD}GitHub:${NC} https://github.com/kchrllokesh321/ShieldOps"
  echo ""
}

if [[ "$1" == "--uninstall" ]] || [[ "$1" == "uninstall" ]]; then
  detect_os
  uninstall
fi

print_banner
detect_os
check_docker
check_port
start_ollama
pull_model
build_scanner
create_command
print_done