#!/usr/bin/env bash
# HoneyNet Server — one-shot install script
# Usage: bash install.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVICE_NAME="honeypot-server"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
VENV_DIR="${SCRIPT_DIR}/venv"
PYTHON_MIN="3.12"

# ── Helpers ─────────────────────────────────────────────────────────────────
info()  { echo -e "\033[1;34m[INFO]\033[0m  $*"; }
ok()    { echo -e "\033[1;32m[ OK ]\033[0m  $*"; }
warn()  { echo -e "\033[1;33m[WARN]\033[0m  $*"; }
error() { echo -e "\033[1;31m[ERR ]\033[0m  $*" >&2; exit 1; }

# ── 1. Check Python version ──────────────────────────────────────────────────
info "Checking Python version (need >= ${PYTHON_MIN})"
PYTHON_BIN=$(command -v python3.12 || command -v python3 || echo "")
[[ -z "$PYTHON_BIN" ]] && error "python3 not found in PATH"

PY_VER=$("$PYTHON_BIN" -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
python3 -c "
import sys
major, minor = $PY_VER.split('.')
if (int(major), int(minor)) < (3, 12):
    sys.exit(1)
" 2>/dev/null || error "Python ${PY_VER} found — need >= ${PYTHON_MIN}"
ok "Python ${PY_VER}"

# ── 2. Create virtualenv ─────────────────────────────────────────────────────
if [[ ! -d "$VENV_DIR" ]]; then
  info "Creating virtualenv at ${VENV_DIR}"
  "$PYTHON_BIN" -m venv "$VENV_DIR"
fi
ok "Virtualenv ready"

VENV_PY="${VENV_DIR}/bin/python"
VENV_PIP="${VENV_DIR}/bin/pip"

# ── 3. Install dependencies ──────────────────────────────────────────────────
info "Installing Python dependencies"
"$VENV_PIP" install --quiet --upgrade pip
"$VENV_PIP" install --quiet -r "${SCRIPT_DIR}/requirements.txt"
ok "Dependencies installed"

# ── 4. Copy .env if missing ──────────────────────────────────────────────────
if [[ ! -f "${SCRIPT_DIR}/.env" ]]; then
  info "Creating .env from .env.example"
  cp "${SCRIPT_DIR}/.env.example" "${SCRIPT_DIR}/.env"
  warn "Edit ${SCRIPT_DIR}/.env and set a strong CA_KEY_PASS before starting"
fi

# ── 5. Create data directories ───────────────────────────────────────────────
mkdir -p "${SCRIPT_DIR}/data/ca"
ok "Data directories ready"

# ── 6. Generate gRPC stubs ───────────────────────────────────────────────────
info "Generating gRPC Python stubs from honeypot.proto"
"$VENV_PY" -m grpc_tools.protoc \
  -I "${SCRIPT_DIR}/server/grpc" \
  --python_out="${SCRIPT_DIR}/server/grpc" \
  --grpc_python_out="${SCRIPT_DIR}/server/grpc" \
  "${SCRIPT_DIR}/server/grpc/honeypot.proto"

# Fix relative imports in generated stubs (grpcio-tools generates absolute imports)
GRPC_FILE="${SCRIPT_DIR}/server/grpc/honeypot_pb2_grpc.py"
if [[ -f "$GRPC_FILE" ]]; then
  sed -i.bak 's/^import honeypot_pb2/from server.grpc import honeypot_pb2/' "$GRPC_FILE"
  rm -f "${GRPC_FILE}.bak"
fi
ok "gRPC stubs generated"

# ── 7. Run Alembic migrations ────────────────────────────────────────────────
info "Running database migrations"
(cd "${SCRIPT_DIR}" && PYTHONPATH="${SCRIPT_DIR}" "${VENV_DIR}/bin/alembic" upgrade head)
ok "Database migrations applied"

# ── 8. Bootstrap CA ─────────────────────────────────────────────────────────
info "Bootstrapping CA (idempotent)"
(cd "${SCRIPT_DIR}" && PYTHONPATH="${SCRIPT_DIR}" "$VENV_PY" -m server.ca.bootstrap)
ok "CA bootstrapped"

# ── 9. Install systemd unit (requires root) ──────────────────────────────────
if [[ $EUID -eq 0 ]]; then
  info "Installing systemd unit to ${SERVICE_FILE}"
  cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=HoneyNet Central Server
After=network.target
Wants=network-online.target

[Service]
Type=exec
WorkingDirectory=${SCRIPT_DIR}
EnvironmentFile=${SCRIPT_DIR}/.env
ExecStart=${VENV_PY} -m server.main
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal
SyslogIdentifier=${SERVICE_NAME}

# Security hardening
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=${SCRIPT_DIR}/data

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable "${SERVICE_NAME}"
  ok "systemd unit installed and enabled"
else
  warn "Not running as root — skipping systemd unit installation"
  warn "To install manually, run this script as root or with sudo"
fi

# ── Done ─────────────────────────────────────────────────────────────────────
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
ok "Installation complete!"
echo ""
echo "  Next steps:"
echo "  1. Edit .env and set a strong CA_KEY_PASS"
[[ $EUID -eq 0 ]] && echo "  2. systemctl start ${SERVICE_NAME}" || \
  echo "  2. source venv/bin/activate && python -m server.main"
echo ""
