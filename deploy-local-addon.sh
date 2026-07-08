#!/usr/bin/env bash
# Deploy ddptohue as a local HA add-on via SCP.
# Requires: mvn, ssh/scp, SSH access to the HA host.
# HA SSH & Terminal add-on default port is 22222; change HA_PORT if yours differs.

set -euo pipefail

HA_HOST="${HA_HOST:-homeassistant.local}"
HA_PORT="${HA_PORT:-22222}"
HA_USER="${HA_USER:-root}"
HA_DEST="/addons/ddptohue"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
JAR_VERSION="1.0.0"
JAR_NAME="ddptohue-${JAR_VERSION}-jar-with-dependencies.jar"
JAR_PATH="${SCRIPT_DIR}/target/${JAR_NAME}"

# ── Build ─────────────────────────────────────────────────────────────────────
echo "==> Building jar..."
mvn -q package -DskipTests -f "${SCRIPT_DIR}/pom.xml"

if [ ! -f "${JAR_PATH}" ]; then
    echo "ERROR: expected jar not found at ${JAR_PATH}" >&2
    exit 1
fi

# ── Stage ─────────────────────────────────────────────────────────────────────
STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "${STAGE_DIR}"' EXIT

cp "${SCRIPT_DIR}/ddptohue/config.yaml"  "${STAGE_DIR}/"
cp "${SCRIPT_DIR}/ddptohue/build.yaml"   "${STAGE_DIR}/"
cp "${SCRIPT_DIR}/ddptohue/run.sh"       "${STAGE_DIR}/"
cp "${SCRIPT_DIR}/ddptohue/server.py"    "${STAGE_DIR}/"
cp "${JAR_PATH}" "${STAGE_DIR}/ddptohue.jar"

# Write a patched Dockerfile that copies the local jar instead of downloading.
cat > "${STAGE_DIR}/Dockerfile" <<'EOF'
ARG BUILD_FROM
FROM $BUILD_FROM

RUN apk add --no-cache openjdk21-jre python3

COPY ddptohue.jar /app/ddptohue.jar
COPY server.py /server.py
COPY run.sh /run.sh
RUN chmod +x /run.sh

CMD ["/run.sh"]
EOF

# ── Deploy ────────────────────────────────────────────────────────────────────
SSH_OPTS="-p ${HA_PORT} -o StrictHostKeyChecking=accept-new"
SCP_OPTS="-P ${HA_PORT} -o StrictHostKeyChecking=accept-new"

echo "==> Creating ${HA_DEST} on ${HA_HOST}..."
# shellcheck disable=SC2086
ssh ${SSH_OPTS} "${HA_USER}@${HA_HOST}" "mkdir -p ${HA_DEST}"

echo "==> Copying add-on files..."
# shellcheck disable=SC2086
scp ${SCP_OPTS} "${STAGE_DIR}"/* "${HA_USER}@${HA_HOST}:${HA_DEST}/"

echo ""
echo "Done. Next steps in Home Assistant:"
echo "  Settings → Apps → Install app → ⋮ → Check for updates"
echo "  The add-on will appear under Local add-ons — install it there."
