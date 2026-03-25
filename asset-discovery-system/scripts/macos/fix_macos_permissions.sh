#!/bin/bash
# When macOS says “nope” to /dev/bpf* — chmod/cleanup hacks

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}"
echo "============================================================"
echo "     macOS Traffic Capture Permission Fix"
echo "============================================================"
echo -e "${NC}"

echo ""
echo "Checking current permissions..."
echo "------------------------------------------------------------"

echo -n "BPF device permissions: "
if ls -la /dev/bpf* 2>/dev/null | head -1 | grep -q "crw"; then
    ls -la /dev/bpf* | head -3
else
    echo -e "${YELLOW}BPF devices not found${NC}"
fi

echo ""
echo "Current user: $(whoami)"
echo "User groups: $(id -Gn)"
echo ""

temp_fix() {
    echo -e "${YELLOW}[Option 1] Temporary Permission Fix${NC}"
    echo "------------------------------------------------------------"
    echo "Modifying /dev/bpf* permissions..."
    sudo chmod 666 /dev/bpf*
    echo -e "${GREEN}Permissions modified${NC}"
    echo "Note: This will be reset after reboot"
    echo ""
}

perm_fix() {
    echo -e "${YELLOW}[Option 2] Permanent Permission Fix${NC}"
    echo "------------------------------------------------------------"
    if sudo launchctl list | grep -q "com.apple.bpf permissions"; then
        echo -e "${GREEN}Permission fix service already exists${NC}"
        return
    fi
    echo "Creating permission fix service..."
    
    sudo tee /Library/LaunchDaemons/com.user.bpf.plist > /dev/null << 'PLIST_EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.user.bpf</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>-c</string>
        <string>chmod 666 /dev/bpf*</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
</dict>
</plist>
PLIST_EOF
    
    sudo launchctl load /Library/LaunchDaemons/com.user.bpf.plist 2>/dev/null || true
    sudo chmod 666 /dev/bpf*
    
    echo -e "${GREEN}Permanent fix complete${NC}"
    echo "Permissions will be set automatically after reboot"
    echo ""
}

sudo_run() {
    echo -e "${YELLOW}[Option 3] Use sudo${NC}"
    echo "------------------------------------------------------------"
    echo "If you don't want to modify system permissions, use sudo:"
    echo ""
    echo "  sudo ./scripts/macos/macos_capture.sh --start-docker -i en0"
    echo "  # Backend: docker compose up -d neo4j redis api web (repo root)"
    echo ""
    echo -e "${YELLOW}Note: sudo capture is not ideal long-term${NC}"
    echo ""
}

echo "Select fix option:"
echo ""
echo "1) Temporary fix - Takes effect immediately, resets after reboot"
echo "2) Permanent fix - Creates system service, persists after reboot"
echo "3) Use sudo - Don't modify system permissions"
echo "4) Exit"
echo ""

read -p "Enter option (1-4): " choice

case $choice in
    1)
        temp_fix
        echo -e "${GREEN}Fix complete! You can now run the capture script.${NC}"
        ;;
    2)
        perm_fix
        echo -e "${GREEN}Fix complete! You can now run the capture script.${NC}"
        ;;
    3)
        sudo_run
        ;;
    4)
        echo "Exiting"
        exit 0
        ;;
    *)
        echo -e "${RED}Invalid option${NC}"
        exit 1
        ;;
esac

echo ""
echo "------------------------------------------------------------"
echo "Verification:"
ls -la /dev/bpf* | head -3
echo ""
echo -e "${GREEN}Capture: ./scripts/macos/macos_capture.sh --start-docker -i en0${NC}"
echo -e "${GREEN}(or start stack manually: docker compose up -d neo4j redis api web)${NC}"
