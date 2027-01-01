#!/usr/bin/env bash
set -euo pipefail

: "${LAB_BUYER_PASS:?LAB_BUYER_PASS must be set}"
: "${LAB_SELLER_PASS:?LAB_SELLER_PASS must be set}"
: "${LAB_ADMIN_PASS:?LAB_ADMIN_PASS must be set}"
: "${KC_SVC_ORDER_SECRET:?KC_SVC_ORDER_SECRET must be set}"
: "${KC_SVC_PAYMENT_SECRET:?KC_SVC_PAYMENT_SECRET must be set}"

tpl="$(< /tmp/realm-marketplace.template.json)"
tpl="${tpl//\$\{env.LAB_BUYER_PASS\}/$LAB_BUYER_PASS}"
tpl="${tpl//\$\{env.LAB_SELLER_PASS\}/$LAB_SELLER_PASS}"
tpl="${tpl//\$\{env.LAB_ADMIN_PASS\}/$LAB_ADMIN_PASS}"
tpl="${tpl//\$\{env.KC_SVC_ORDER_SECRET\}/$KC_SVC_ORDER_SECRET}"
tpl="${tpl//\$\{env.KC_SVC_PAYMENT_SECRET\}/$KC_SVC_PAYMENT_SECRET}"

mkdir -p /opt/keycloak/data/import
printf '%s' "$tpl" > /opt/keycloak/data/import/realm-marketplace.json

exec /opt/keycloak/bin/kc.sh start-dev --import-realm
