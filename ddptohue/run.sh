#!/usr/bin/with-contenv bashio

MODE=$(bashio::config 'mode')
BRIDGE_IP=$(bashio::config 'bridge_ip')
APP_NAME=$(bashio::config 'app_name')
DDP_PORT=$(bashio::config 'ddp_port')
DTLS_IMPL=$(bashio::config 'dtls_implementation')

PROPS=/config/ddptohue.properties
INGRESS_PORT="${INGRESS_PORT:-8099}"

# ── Init mode ────────────────────────────────────────────────────────────────
if [ "$MODE" = "init" ]; then
    bashio::log.info "Init mode: registering with Hue bridge at ${BRIDGE_IP} ..."
    bashio::log.info "Make sure the link button on the bridge is pressed first."
    java -jar /app/ddptohue.jar init "$BRIDGE_IP" "$APP_NAME" "$PROPS"
    bashio::log.info "Init complete. Edit /addon_configs/ddptohue/ddptohue.properties"
    bashio::log.info "to adjust channel mappings, then set mode to 'run' and restart."
    exit 0
fi

# ── Run mode ─────────────────────────────────────────────────────────────────
if [ ! -f "$PROPS" ]; then
    bashio::log.error "No properties file found at ${PROPS}. Run in 'init' mode first."
    exit 1
fi

# Merge runtime settings from HA config into the properties file in place.
sed -i '/^ddp\.port=/d' "$PROPS"
echo "ddp.port=${DDP_PORT}" >> "$PROPS"

sed -i '/^dtls\.implementation=/d' "$PROPS"
echo "dtls.implementation=${DTLS_IMPL}" >> "$PROPS"

bashio::log.info "Starting properties editor on port ${INGRESS_PORT} ..."
python3 /server.py &

bashio::log.info "Starting ddptohue (DDP port ${DDP_PORT}, DTLS ${DTLS_IMPL}) ..."
exec java -jar /app/ddptohue.jar "$PROPS"
