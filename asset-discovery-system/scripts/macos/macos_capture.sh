#!/bin/bash
# Run Zeek on the host NIC — Docker won’t magically see your Mac traffic

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$(dirname "$SCRIPT_DIR")")"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

ZEEK_LOG_DIR="$PROJECT_DIR/data/logs/zeek"
DEFAULT_INTERFACE="en0"
START_DOCKER=0

docker_stack_up() {
    echo -e "${YELLOW}Starting Docker stack (neo4j, redis, api, web)...${NC}"
    if ! docker info &> /dev/null; then
        echo -e "${RED}Error: Docker is not running (start Docker Desktop)${NC}"
        exit 1
    fi
    local dc
    if docker compose version &> /dev/null; then
        dc="docker compose"
    else
        dc="docker-compose"
    fi
    ( cd "$PROJECT_DIR" && $dc up -d neo4j redis api web )
    echo -e "${GREEN}Docker stack command: cd \"$PROJECT_DIR\" && $dc up -d neo4j redis api web${NC}"
}

show_help() {
    cat << EOF
macOS Real-time Traffic Capture Script

Usage: $0 [options]

Options:
    -i, --interface     Specify network interface (default: en0)
    --start-docker      Before capture, run: docker compose up -d neo4j redis api web
    -l, --list          List available interfaces
    -h, --help          Show help

Examples:
    $0                      # Capture on en0 (Zeek only; API must already be up for log processor)
    $0 --start-docker       # Start backend stack, then capture on en0
    $0 -i en1               # Capture on en1
    $0 --start-docker -i en1

Manual Docker (from repo root):
    docker compose up -d neo4j redis api web

Notes:
    Uses host Zeek (brew install zeek). Logs go to: $ZEEK_LOG_DIR

EOF
}

list_interfaces() {
    echo -e "${GREEN}Available Interfaces:${NC}"
    echo ""
    networksetup -listallhardwareports | grep -E "(Device|Hardware Port)"
    echo ""
    echo -e "${YELLOW}Hint: Usually en0 is Wi-Fi, en1 is wired${NC}"
}

check_zeek() {
    if ! command -v zeek &> /dev/null; then
        echo -e "${RED}Error: Zeek is not installed${NC}"
        echo ""
        echo "Please install Zeek:"
        echo "  brew install zeek"
        echo ""
        echo "If you don't have Homebrew, install it first:"
        echo '  /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"'
        exit 1
    fi
    ZEEK_VERSION=$(zeek --version | head -1)
    echo -e "${GREEN}Zeek installed: $ZEEK_VERSION${NC}"
}

setup_log_dir() {
    mkdir -p "$ZEEK_LOG_DIR"
    echo -e "${GREEN}Log directory: $(cd "$ZEEK_LOG_DIR" && pwd)${NC}"
}

check_interface() {
    local iface=$1
    if ! ifconfig "$iface" &> /dev/null; then
        echo -e "${RED}Error: Interface $iface does not exist${NC}"
        echo ""
        list_interfaces
        exit 1
    fi
    echo -e "${GREEN}Interface $iface exists${NC}"
}

main() {
    local INTERFACE="$DEFAULT_INTERFACE"
    while [[ $# -gt 0 ]]; do
        case $1 in
            -i|--interface)
                INTERFACE="$2"
                shift 2
                ;;
            --start-docker)
                START_DOCKER=1
                shift
                ;;
            -l|--list)
                list_interfaces
                exit 0
                ;;
            -h|--help)
                show_help
                exit 0
                ;;
            *)
                echo -e "${RED}Unknown option: $1${NC}"
                show_help
                exit 1
                ;;
        esac
    done
    
    echo "=========================================="
    echo "  macOS Zeek Real-time Traffic Capture"
    echo "=========================================="
    echo ""

    if [[ "$START_DOCKER" -eq 1 ]]; then
        docker_stack_up
        echo ""
    fi

    check_zeek
    check_interface "$INTERFACE"
    setup_log_dir
    
    cd "$ZEEK_LOG_DIR"
    
    echo ""
    echo -e "${GREEN}Starting traffic capture...${NC}"
    echo -e "${YELLOW}Interface: $INTERFACE${NC}"
    echo -e "${YELLOW}Log directory: $(pwd)${NC}"
    echo -e "${YELLOW}Press Ctrl+C to stop capture${NC}"
    echo ""
    
    exec zeek -i "$INTERFACE" local
}

main "$@"
