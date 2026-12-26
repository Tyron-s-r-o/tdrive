#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# certbot --deploy-hook for the upload gateway's certificate ([gateway] in config.toml): copies the
# renewed chain and key to where the server may read them and reloads the server. Uploads in progress
# continue. Install to /usr/local/sbin/, set the names below, then:
#   certbot certonly -d upload.example.com --deploy-hook /usr/local/sbin/gateway-cert-hook.sh
set -eu

DOMAIN=upload.example.com
OWNER=tdrive
UNIT=tdrive-server.service
DEST=/etc/tdrive/upload             # gateway.tls_cert and gateway.tls_key point here

# certbot calls the hook for every certificate on this machine.
case " ${RENEWED_DOMAINS:-} " in
    *" $DOMAIN "*) ;;
    *) exit 0 ;;
esac
: "${RENEWED_LINEAGE:?not run by certbot}"

install -d -m 0700 -o "$OWNER" -g "$OWNER" "$DEST"
install -m 0600 -o "$OWNER" -g "$OWNER" "$RENEWED_LINEAGE/fullchain.pem" "$DEST/fullchain.pem"
install -m 0600 -o "$OWNER" -g "$OWNER" "$RENEWED_LINEAGE/privkey.pem" "$DEST/privkey.pem"
systemctl reload "$UNIT"
