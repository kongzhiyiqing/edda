#!/bin/bash
# One-shot: optional Docker stack → Zeek on host NIC → realtime log processor (same terminal).
# Zeek runs with cwd = data/logs/zeek so *.log lands where the processor watches.

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$(dirname "$SCRIPT_DIR")")"
cd "$PROJECT_DIR"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

INTERFACE="en0"
NO_DOCKER=0
SKIP_CLEAR=0
ZEEK_PID=""

resolve_python() {
    if [[ -x "$PROJECT_DIR/.venv/bin/python3" ]]; then
        echo "$PROJECT_DIR/.venv/bin/python3"
        return
    fi
    local parent_venv
    parent_venv="$(dirname "$PROJECT_DIR")/.venv/bin/python3"
    if [[ -x "$parent_venv" ]]; then
        echo "$parent_venv"
        return
    fi
    command -v python3
}

show_help() {
    cat << EOF
Zeek capture + realtime API processor (single script)

Usage: $0 [options] [interface]

  interface          Network interface (default: en0)

Options:
  --no-docker        Do not run docker compose (assume API is already up)
  --no-clear-logs    Do not delete existing data/logs/zeek/*.log before capture
  -h, --help         This help

Examples:
  $0                 # docker up + Zeek on en0 + processor
  $0 en1             # same, use en1
  $0 --no-docker en0 # only Zeek + processor

Docker (from repo root), if not using --no-docker:
  docker compose up -d neo4j redis api web

Stop: Ctrl+C (Zeek is stopped automatically).

EOF
}

while [[ $# -gt 0 ]]; do
    case $1 in
        --no-docker)
            NO_DOCKER=1
            shift
            ;;
        --no-clear-logs)
            SKIP_CLEAR=1
            shift
            ;;
        -h|--help)
            show_help
            exit 0
            ;;
        -*)
            echo -e "${RED}Unknown option: $1${NC}" >&2
            show_help
            exit 1
            ;;
        *)
            INTERFACE="$1"
            shift
            ;;
    esac
done

DOCKER_COMPOSE=""
if [[ "$NO_DOCKER" -eq 0 ]]; then
    if ! docker info &> /dev/null; then
        echo -e "${RED}Docker is not running. Start Docker Desktop, or use --no-docker.${NC}" >&2
        exit 1
    fi
    if docker compose version &> /dev/null; then
        DOCKER_COMPOSE="docker compose"
    else
        DOCKER_COMPOSE="docker-compose"
    fi
fi

PYTHON_BIN="$(resolve_python)"
if [[ -z "$PYTHON_BIN" ]]; then
    echo -e "${RED}python3 not found. Create .venv or install Python.${NC}" >&2
    exit 1
fi
ZEEK_LOG_DIR="$PROJECT_DIR/data/logs/zeek"
PROCESSOR="$PROJECT_DIR/scripts/utils/realtime_processor_enhanced.py"

cleanup() {
    if [[ -n "$ZEEK_PID" ]] && kill -0 "$ZEEK_PID" 2>/dev/null; then
        sudo kill "$ZEEK_PID" 2>/dev/null || kill "$ZEEK_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}  Zeek capture + realtime processor${NC}"
echo -e "${BLUE}========================================${NC}"

if [[ "$NO_DOCKER" -eq 0 ]]; then
    echo -e "\n${YELLOW}[1/5] Docker: neo4j redis api web${NC}"
    echo -e "${BLUE}  cd \"$PROJECT_DIR\" && $DOCKER_COMPOSE up -d neo4j redis api web${NC}"
    $DOCKER_COMPOSE up -d neo4j redis api web
else
    echo -e "\n${YELLOW}[1/5] Skipping Docker (--no-docker)${NC}"
fi

echo -e "\n${YELLOW}[2/5] Wait for API http://localhost:8000/health ...${NC}"
ok=0
for i in $(seq 1 90); do
    if curl -sf http://localhost:8000/health > /dev/null; then
        ok=1
        break
    fi
    sleep 1
    echo -n "."
done
echo ""
if [[ "$ok" -ne 1 ]]; then
    echo -e "${RED}API not reachable. Start stack: docker compose up -d neo4j redis api web${NC}" >&2
    exit 1
fi
echo -e "${GREEN}API is up${NC}"

# Zeek can use user-accessible BPF (after fix_macos_permissions.sh) or sudo; avoid background sudo + dot spinner fighting the password prompt.
NEED_SUDO_ZEEK=0
if [[ -r /dev/bpf0 && -w /dev/bpf0 ]]; then
    :
else
    NEED_SUDO_ZEEK=1
    echo -e "${YELLOW}/dev/bpf0 is not fully accessible to your user; Zeek will run with sudo.${NC}"
fi

if ! command -v zeek &> /dev/null; then
    echo -e "${RED}zeek not found. Install: brew install zeek${NC}" >&2
    exit 1
fi

if [[ ! -f "$PROCESSOR" ]]; then
    echo -e "${RED}Missing $PROCESSOR${NC}" >&2
    exit 1
fi

mkdir -p "$ZEEK_LOG_DIR"

ZEEK_POLICY="$PROJECT_DIR/config/zeek/local.zeek"
if [[ ! -f "$ZEEK_POLICY" ]]; then
    echo -e "${RED}Missing Zeek policy: $ZEEK_POLICY${NC}" >&2
    exit 1
fi

echo -e "\n${YELLOW}[3/5] Log dir: $ZEEK_LOG_DIR${NC}"
if [[ "$SKIP_CLEAR" -eq 0 ]]; then
    rm -f "$ZEEK_LOG_DIR"/*.log
    rm -f "$ZEEK_LOG_DIR"/zeek-stderr.log "$ZEEK_LOG_DIR"/zeek-stdout.log
    echo -e "${GREEN}Cleared old *.log (use --no-clear-logs to keep)${NC}"
else
    echo -e "${YELLOW}Keeping existing logs${NC}"
fi

if ! ifconfig "$INTERFACE" &>/dev/null; then
    echo -e "${RED}Interface '$INTERFACE' not found. Try: networksetup -listallhardwareports${NC}" >&2
    exit 1
fi

echo -e "\n${YELLOW}[4/5] Starting Zeek on ${INTERFACE} (policy: config/zeek/local.zeek) ...${NC}"
echo -e "${BLUE}  Logs go to: $ZEEK_LOG_DIR${NC}"

cd "$ZEEK_LOG_DIR"
# Use project local.zeek (JSON + protocols). Bare \"local\" uses only Zeek install site, not this repo.
if [[ "$NEED_SUDO_ZEEK" -eq 0 ]]; then
    echo -e "${GREEN}  Running Zeek without sudo (BPF is user-accessible).${NC}"
    zeek -i "$INTERFACE" "$ZEEK_POLICY" >>"$ZEEK_LOG_DIR/zeek-stdout.log" 2>>"$ZEEK_LOG_DIR/zeek-stderr.log" &
    ZEEK_PID=$!
else
    # Authenticate in the foreground so the conn.log wait loop never prints dots on top of sudo's password prompt.
    echo -e "${BLUE}  Sudo is required: enter your password when prompted (nothing else prints until you finish).${NC}"
    if ! sudo -n true 2>/dev/null; then
        sudo -v || { echo -e "${RED}sudo authentication failed.${NC}" >&2; cd "$PROJECT_DIR"; exit 1; }
    fi
    sudo zeek -i "$INTERFACE" "$ZEEK_POLICY" >>"$ZEEK_LOG_DIR/zeek-stdout.log" 2>>"$ZEEK_LOG_DIR/zeek-stderr.log" &
    ZEEK_PID=$!
fi
cd "$PROJECT_DIR"

if ! kill -0 "$ZEEK_PID" 2>/dev/null; then
    echo -e "${RED}Zeek did not start (sudo failed?).${NC}" >&2
    [[ -f "$ZEEK_LOG_DIR/zeek-stderr.log" ]] && cat "$ZEEK_LOG_DIR/zeek-stderr.log" >&2
    exit 1
fi

echo -e "${GREEN}Zeek supervisor PID: $ZEEK_PID (check zeek-stderr.log if no conn.log)${NC}"

echo -e "${YELLOW}Waiting for conn*.log (up to 45s, generate some traffic if needed)...${NC}"
have_conn=0
for _ in $(seq 1 45); do
    if compgen -G "$ZEEK_LOG_DIR/conn*.log" > /dev/null 2>&1; then
        have_conn=1
        break
    fi
    sleep 1
    echo -n "."
done
echo ""
if [[ "$have_conn" -ne 1 ]]; then
    echo -e "${RED}No conn*.log appeared. Zeek stderr (last 40 lines):${NC}" >&2
    tail -40 "$ZEEK_LOG_DIR/zeek-stderr.log" 2>/dev/null || echo "(no stderr file)"
    echo -e "${YELLOW}Tips: correct interface? try: $0 en1   |   BPF: scripts/macos/fix_macos_permissions.sh${NC}" >&2
    exit 1
fi
echo -e "${GREEN}Zeek is writing logs.${NC}"

echo -e "\n${YELLOW}[5/5] Realtime processor (${PYTHON_BIN}) ...${NC}"
echo -e "${BLUE}Ctrl+C stops processor and Zeek.${NC}\n"

"$PYTHON_BIN" "$PROCESSOR" --log-dir "$ZEEK_LOG_DIR" --interval 5

echo -e "\n${GREEN}Processor exited.${NC}"
