#!/usr/bin/env bash
# Deploy and validate the Falco rules for the EDR evaluation lab.
# Supports a host Falco binary or an existing Docker container.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
RULES_SRC="$SCRIPT_DIR/falco_rules_missing.yaml"
RULES_REL="/etc/falco/rules.d/edr-missing-detections.yaml"
DRY_RUN="${1:-}"
FALCO_CONTAINER="${FALCO_CONTAINER:-}"

info() { echo "[deploy] $*"; }
warn() { echo "[warn] $*"; }
err() { echo "[error] $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || err "Run as root: sudo bash $0"
command -v python3 >/dev/null 2>&1 || err "Python3 not found"
[[ -f "$RULES_SRC" ]] || err "Rules file not found: $RULES_SRC"
[[ -n "$FALCO_CONTAINER" ]] || FALCO_CONTAINER="$(docker ps --format '{{.Names}}' 2>/dev/null | grep -i falco | head -1 || true)"
FALCO_BIN="$(command -v falco 2>/dev/null || true)"
[[ -n "$FALCO_BIN" || -n "$FALCO_CONTAINER" ]] || err "Falco not found (host binary or running Docker container)"

if [[ -n "$FALCO_BIN" ]]; then
    info "Falco: $($FALCO_BIN --version 2>&1 | head -1)"
else
    info "Falco container: $FALCO_CONTAINER"
    info "Falco: $(docker exec "$FALCO_CONTAINER" falco --version 2>&1 | head -1)"
fi
info "Kernel: $(uname -r)"

# Validate before writing into the active rules directory.
if [[ -n "$FALCO_BIN" ]]; then
    "$FALCO_BIN" --validate "$RULES_SRC" || err "Rule validation failed; active rules were not changed"
else
    docker cp "$RULES_SRC" "$FALCO_CONTAINER:/tmp/edr-missing-detections.yaml"
    if ! docker exec "$FALCO_CONTAINER" falco --validate /tmp/edr-missing-detections.yaml; then
        docker exec "$FALCO_CONTAINER" rm -f /tmp/edr-missing-detections.yaml || true
        err "Rule validation failed; active rules were not changed"
    fi
    docker exec "$FALCO_CONTAINER" rm -f /tmp/edr-missing-detections.yaml || true
fi
info "Falco rules validate"

python3 -c "import py_compile; py_compile.compile('$SCRIPT_DIR/edr_pipeline.py', doraise=True)" \
    || err "Pipeline Python syntax check failed"
info "Pipeline Python syntax is valid"

if [[ "$DRY_RUN" == "--dry-run" ]]; then
    info "Dry run complete; active Falco configuration was not changed"
    exit 0
fi

BACKUP="/tmp/edr-missing-detections.yaml.backup.$(date +%Y%m%d%H%M%S).$$"
BACKUP_CREATED=0
HOST_SERVICE_ACTIVE=0
restore_active_rules() {
    if [[ -n "$FALCO_BIN" ]]; then
        if [[ $BACKUP_CREATED -eq 1 ]]; then
            install -m 0644 "$BACKUP" "$RULES_REL" || return 1
        else
            rm -f "$RULES_REL" || return 1
        fi
        if [[ $HOST_SERVICE_ACTIVE -eq 1 ]]; then
            systemctl restart falco >/dev/null 2>&1 || return 1
        fi
    else
        if [[ $BACKUP_CREATED -eq 1 ]]; then
            docker exec -i "$FALCO_CONTAINER" sh -c "cat > '$RULES_REL'" < "$BACKUP" || return 1
        else
            docker exec "$FALCO_CONTAINER" rm -f "$RULES_REL" || return 1
        fi
        docker restart "$FALCO_CONTAINER" >/dev/null || return 1
    fi
}

if [[ -n "$FALCO_BIN" ]]; then
    mkdir -p "$(dirname "$RULES_REL")"
    if [[ -f "$RULES_REL" ]]; then
        cp -a "$RULES_REL" "$BACKUP"
        BACKUP_CREATED=1
    fi
    install -m 0644 "$RULES_SRC" "$RULES_REL"
    if systemctl is-active --quiet falco 2>/dev/null; then
        HOST_SERVICE_ACTIVE=1
        if ! systemctl restart falco; then
            restore_active_rules || warn "Automatic rule rollback failed; backup: $BACKUP"
            err "Falco restart failed after rules update"
        fi
        sleep 3
        if ! systemctl is-active --quiet falco; then
            restore_active_rules || warn "Automatic rule rollback failed; backup: $BACKUP"
            err "Falco failed to restart; rules were rolled back"
        fi
    else
        warn "Rules copied to $RULES_REL; restart the host Falco service to load them"
    fi
else
    if docker exec "$FALCO_CONTAINER" test -f "$RULES_REL"; then
        docker exec "$FALCO_CONTAINER" cat "$RULES_REL" > "$BACKUP"
        BACKUP_CREATED=1
    fi
    docker cp "$RULES_SRC" "$FALCO_CONTAINER:$RULES_REL"
    if ! docker restart "$FALCO_CONTAINER" >/dev/null; then
        restore_active_rules || warn "Automatic rule rollback failed; backup: $BACKUP"
        err "Falco container restart failed after rules update"
    fi
    sleep 3
    if [[ "$(docker inspect -f '{{.State.Running}}' "$FALCO_CONTAINER")" != "true" ]]; then
        restore_active_rules || warn "Automatic rule rollback failed; backup: $BACKUP"
        err "Falco container failed to restart; rules were rolled back"
    fi
fi
info "Validated rules deployed and Falco restarted"

# The preflight gate verifies a real syscall event reaches the configured log.
cd "$SCRIPT_DIR"
if ! python3 - <<'PY'
from edr_pipeline import preflight_check
issues = preflight_check("falco", "linux")
for issue in issues:
    print(issue)
if any(issue.startswith("CRITICAL") for issue in issues):
    raise SystemExit("Falco preflight failed; do not run attack probes")
print("Falco preflight passed" if not issues else "Falco preflight passed with warnings")
PY
then
    restore_active_rules || warn "Automatic rule rollback failed; backup: $BACKUP"
    err "Falco preflight failed; previous rules were restored"
fi

MULTIARCH="$(gcc -print-multiarch 2>/dev/null || true)"
LIBURING_DEV_AVAILABLE=0
for lib_dir in "/usr/lib/$MULTIARCH" "/usr/local/lib/$MULTIARCH" /usr/local/lib /usr/lib; do
    [[ ! -e "$lib_dir/liburing.so" ]] || LIBURING_DEV_AVAILABLE=1
done
if { [[ -r /usr/include/liburing.h ]] || [[ -r /usr/local/include/liburing.h ]]; } \
        && [[ $LIBURING_DEV_AVAILABLE -eq 1 ]]; then
    info "liburing development files are available"
else
    warn "liburing development files are missing; apt was not invoked"
    warn "Install with: sudo bash $SCRIPT_DIR/install_probe_deps.sh"
fi
if ! command -v clang >/dev/null 2>&1; then
    warn "clang missing; ADV-01 BPF probe cannot compile"
fi

cat <<EOF

Next:
  cd "$SCRIPT_DIR"
  python3 edr_pipeline.py run --engagement test-$(date +%Y%m%d) --edr falco --os linux

URING-01 and ADV-01 are reported as blocked/skipped when required dependencies
or explicit operator inputs are missing. Do not count those rows as MISS.
EOF
