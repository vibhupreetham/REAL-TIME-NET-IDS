#!/bin/bash
# ===========================================================================
# NetGuard IDS — Local Deployment Script (macOS)
# ===========================================================================
# This script builds the frontend, sets up the Python environment, and
# starts the full NetGuard IDS stack as a single process capturing REAL
# network traffic from your Mac's Wi-Fi (en0) interface.
#
# Usage:
#   sudo ./deploy_local.sh
#
# Requirements:
#   - Python 3.10+ (python3)
#   - Node.js 18+ (node, npm)
#   - Must be run with sudo (for packet capture privileges)
# ===========================================================================

set -e

# Colors for terminal output
RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m' # No Color

echo -e "${CYAN}${BOLD}"
echo "╔═══════════════════════════════════════════════════════════╗"
echo "║          NetGuard IDS — Local Deployment                 ║"
echo "║          Real-Time Wi-Fi Traffic Analysis                ║"
echo "╚═══════════════════════════════════════════════════════════╝"
echo -e "${NC}"

# Get the directory where this script lives
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

# ---------------------------------------------------------------------------
# Step 1: Check prerequisites
# ---------------------------------------------------------------------------
echo -e "${YELLOW}[1/5] Checking prerequisites...${NC}"

if ! command -v python3 &> /dev/null; then
    echo -e "${RED}✗ python3 is not installed. Please install Python 3.10+.${NC}"
    exit 1
fi
echo -e "  ${GREEN}✓${NC} python3 found: $(python3 --version)"

if ! command -v node &> /dev/null; then
    echo -e "${RED}✗ node is not installed. Please install Node.js 18+.${NC}"
    exit 1
fi
echo -e "  ${GREEN}✓${NC} node found: $(node --version)"

if ! command -v npm &> /dev/null; then
    echo -e "${RED}✗ npm is not installed.${NC}"
    exit 1
fi
echo -e "  ${GREEN}✓${NC} npm found: $(npm --version)"

if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}✗ This script must be run with sudo for packet capture.${NC}"
    echo -e "  Run: ${BOLD}sudo ./deploy_local.sh${NC}"
    exit 1
fi
echo -e "  ${GREEN}✓${NC} Running with root privileges"

# ---------------------------------------------------------------------------
# Step 2: Build the React frontend
# ---------------------------------------------------------------------------
echo ""
echo -e "${YELLOW}[2/5] Building React frontend...${NC}"

cd "$SCRIPT_DIR/frontend"

if [ ! -d "node_modules" ]; then
    echo -e "  Installing npm dependencies..."
    npm install --silent
fi

echo -e "  Running production build..."
npm run build --silent
echo -e "  ${GREEN}✓${NC} Frontend built to frontend/dist/"

# ---------------------------------------------------------------------------
# Step 3: Set up Python virtual environment
# ---------------------------------------------------------------------------
echo ""
echo -e "${YELLOW}[3/5] Setting up Python environment...${NC}"

cd "$SCRIPT_DIR"

if [ ! -d "backend/.venv" ]; then
    echo -e "  Creating virtual environment..."
    python3 -m venv backend/.venv
fi

echo -e "  Installing Python dependencies..."
backend/.venv/bin/pip install -q -r backend/requirements.txt
echo -e "  ${GREEN}✓${NC} Python environment ready"

# ---------------------------------------------------------------------------
# Step 4: Detect network interface
# ---------------------------------------------------------------------------
echo ""
echo -e "${YELLOW}[4/5] Detecting active network interface...${NC}"

# Try to detect the active Wi-Fi interface
IFACE="en0"
if ifconfig "$IFACE" 2>/dev/null | grep -q "inet "; then
    IP_ADDR=$(ifconfig "$IFACE" | grep "inet " | awk '{print $2}')
    echo -e "  ${GREEN}✓${NC} Interface ${BOLD}${IFACE}${NC} is active (IP: ${IP_ADDR})"
else
    echo -e "  ${YELLOW}⚠${NC} en0 does not appear to have an IP. Trying en1..."
    IFACE="en1"
    if ifconfig "$IFACE" 2>/dev/null | grep -q "inet "; then
        IP_ADDR=$(ifconfig "$IFACE" | grep "inet " | awk '{print $2}')
        echo -e "  ${GREEN}✓${NC} Interface ${BOLD}${IFACE}${NC} is active (IP: ${IP_ADDR})"
    else
        echo -e "  ${YELLOW}⚠${NC} No active Wi-Fi interface found. Using en0 as default."
        IFACE="en0"
    fi
fi

# ---------------------------------------------------------------------------
# Step 5: Launch NetGuard IDS
# ---------------------------------------------------------------------------
echo ""
echo -e "${YELLOW}[5/5] Launching NetGuard IDS...${NC}"
echo ""
echo -e "${GREEN}${BOLD}╔═══════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}${BOLD}║  NetGuard IDS is starting!                               ║${NC}"
echo -e "${GREEN}${BOLD}║                                                           ║${NC}"
echo -e "${GREEN}${BOLD}║  Dashboard:  http://localhost:8000                        ║${NC}"
echo -e "${GREEN}${BOLD}║  API:        http://localhost:8000/api/status             ║${NC}"
echo -e "${GREEN}${BOLD}║  Interface:  ${IFACE} (Real Wi-Fi Traffic)                     ║${NC}"
echo -e "${GREEN}${BOLD}║                                                           ║${NC}"
echo -e "${GREEN}${BOLD}║  Press Ctrl+C to stop.                                   ║${NC}"
echo -e "${GREEN}${BOLD}╚═══════════════════════════════════════════════════════════╝${NC}"
echo ""

# Export the interface for the backend to use
export NETGUARD_INTERFACE="$IFACE"

# Start the backend (which also serves the built frontend)
cd "$SCRIPT_DIR"
PYTHONPATH=. exec backend/.venv/bin/python -m uvicorn backend.app.main:app \
    --host 0.0.0.0 \
    --port 8000 \
    --log-level info
