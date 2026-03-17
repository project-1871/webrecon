#!/usr/bin/env bash
# install.sh — WebRecon dependency installer
# Run once before first use: bash install.sh

set -e
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "═══════════════════════════════════════════"
echo "  WebRecon — Dependency Installer"
echo "═══════════════════════════════════════════"
echo ""

# ── Python packages ────────────────────────────────────────────────────────
echo "[ 1/4 ]  Installing Python packages..."
pip install --quiet nvdlib jinja2 weasyprint requests urllib3
echo "         ✓ Python packages installed"

# ── Check whatweb ──────────────────────────────────────────────────────────
echo ""
echo "[ 2/4 ]  Checking whatweb..."
if command -v whatweb &>/dev/null; then
    echo "         ✓ whatweb found: $(whatweb --version 2>&1 | head -1)"
else
    echo "         ✗ whatweb not found"
    echo "           Install with: sudo pacman -S whatweb"
fi

# ── Create reports directory ───────────────────────────────────────────────
echo ""
echo "[ 3/4 ]  Creating reports directory..."
mkdir -p "$SCRIPT_DIR/reports"
echo "         ✓ $SCRIPT_DIR/reports"

# ── Make executable ────────────────────────────────────────────────────────
echo ""
echo "[ 4/4 ]  Setting permissions..."
chmod +x "$SCRIPT_DIR/webrecon.py"
echo "         ✓ webrecon.py is executable"

# ── Optional: NVD API key ──────────────────────────────────────────────────
echo ""
echo "═══════════════════════════════════════════"
echo "  OPTIONAL: NVD API Key"
echo "═══════════════════════════════════════════"
echo ""
echo "  Without a key: CVE lookup takes ~6.5s per technology (NVD free tier limit)."
echo "  With a key:    ~0.6s per technology (10x faster)."
echo ""
echo "  Get a free key at: https://nvd.nist.gov/developers/request-an-api-key"
echo ""
echo "  To use your key, run WebRecon like this:"
echo "  NVD_API_KEY=your-key-here python3 webrecon.py"
echo ""
echo "  Or add this to ~/.bashrc:"
echo "  export NVD_API_KEY=your-key-here"
echo ""

# ── Done ───────────────────────────────────────────────────────────────────
echo "═══════════════════════════════════════════"
echo "  Installation complete!"
echo ""
echo "  Launch:   python3 $SCRIPT_DIR/webrecon.py"
echo "═══════════════════════════════════════════"
