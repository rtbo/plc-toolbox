#!/usr/bin/env bash
#
# gen_pki.sh — Generates a test PKI for OPC/UA
#
#   Private keys (RSA 2048)             : root, intermediate, client, server
#   Self-signed certificates            : root, intermediate, client, server
#   Certificates signed by root         : intermediate, client, server
#   Certificates signed by intermediate : client, server
#
# Usage : ./gen_pki.sh [output_directory]   (by default : ./pki)
#
set -euo pipefail

OUT_DIR="${1:-pki}"
DAYS_ROOT=3650
DAYS_INTERMEDIATE=1825
DAYS_LEAF=730
KEY_BITS=2048

TRUSTED_CERT_DIR="$OUT_DIR/trusted"
ISSUERS_CERT_DIR="$OUT_DIR/issuers"
LEAFS_CERT_DIR="$OUT_DIR/leafs"
CSR_DIR="$OUT_DIR/csr"
KEY_DIR="$OUT_DIR/private"
CONF_DIR="$(cd "$(dirname "$0")" && pwd)/configs"

mkdir -p "$TRUSTED_CERT_DIR" "$ISSUERS_CERT_DIR" "$LEAFS_CERT_DIR" "$CSR_DIR" "$KEY_DIR"
chmod 700 "$KEY_DIR"

# ---------------------------------------------------------------- clés
echo "== Generating private keys RSA $KEY_BITS =="
for name in root intermediate client server; do
    openssl genrsa -out "$KEY_DIR/${name}_key.pem" "$KEY_BITS"
done

# ------------------------------------------------- racine (auto-signée)
echo "== root CA (self-signed) =="
openssl req -x509 -new -sha256 \
    -key "$KEY_DIR/root_key.pem" \
    -out "$TRUSTED_CERT_DIR/root_ca.pem" \
    -days "$DAYS_ROOT" \
    -config "$CONF_DIR/root.cnf"

# ------------------------------------------ intermédiaire (signé racine)
echo "== intermediate CA (signed by root) =="
openssl req -new -sha256 \
    -key "$KEY_DIR/intermediate_key.pem" \
    -out "$CSR_DIR/intermediate.csr" \
    -config "$CONF_DIR/intermediate.cnf"

openssl x509 -req -sha256 \
    -in "$CSR_DIR/intermediate.csr" \
    -CA "$TRUSTED_CERT_DIR/root_ca.pem" \
    -CAkey "$KEY_DIR/root_key.pem" \
    -CAcreateserial \
    -out "$ISSUERS_CERT_DIR/intermediate_ca.pem" \
    -days "$DAYS_INTERMEDIATE" \
    -extfile "$CONF_DIR/root.cnf" \
    -extensions v3_intermediate_ca

# ------------------------------------------------------- leaf certificates
# $1 = type (client|server), $2 = conf, $3 = output filename
gen_selfsigned() { # type conf out_name
    echo "== $1 self-signed =="
    openssl req -x509 -new -sha256 \
        -key "$KEY_DIR/${1}_key.pem" \
        -out "$TRUSTED_CERT_DIR/$3" \
        -days "$DAYS_LEAF" \
        -config "$CONF_DIR/$2"
}

gen_signed() { # type conf issuer_cert issuer_key out_name
    echo "== $1 signed by $4 =="
    openssl req -new -sha256 \
        -key "$KEY_DIR/${1}_key.pem" \
        -out "$CSR_DIR/$1.csr" \
        -config "$CONF_DIR/$2"

    openssl x509 -req -sha256 \
        -in "$CSR_DIR/$1.csr" \
        -CA "$3" \
        -CAkey "$4" \
        -CAcreateserial \
        -out "$LEAFS_CERT_DIR/$5" \
        -days "$DAYS_LEAF" \
        -extfile "$CONF_DIR/$2" \
        -extensions v3_req
}

# self-signed
gen_selfsigned client   client.cnf  client_selfsigned.pem
gen_selfsigned server   server.cnf  server_selfsigned.pem

# signed by root
gen_signed client client.cnf "$TRUSTED_CERT_DIR/root_ca.pem"        "$KEY_DIR/root_key.pem"        client_signed_by_root.pem
gen_signed server server.cnf "$TRUSTED_CERT_DIR/root_ca.pem"        "$KEY_DIR/root_key.pem"        server_signed_by_root.pem

# signed by intermeditate
gen_signed client client.cnf "$ISSUERS_CERT_DIR/intermediate_ca.pem" "$KEY_DIR/intermediate_key.pem" client_signed_by_intermediate.pem
gen_signed server server.cnf "$ISSUERS_CERT_DIR/intermediate_ca.pem" "$KEY_DIR/intermediate_key.pem" server_signed_by_intermediate.pem

# ---------------------------------------------------------------- cleanup CSR

rm -rf "$CSR_DIR"

# ---------------------------------------------------------------- vérification
echo "== Verifying chains =="
openssl verify -CAfile "$TRUSTED_CERT_DIR/root_ca.pem" \
    "$ISSUERS_CERT_DIR/intermediate_ca.pem" \
    "$LEAFS_CERT_DIR/client_signed_by_root.pem" \
    "$LEAFS_CERT_DIR/server_signed_by_root.pem"

openssl verify -CAfile "$TRUSTED_CERT_DIR/root_ca.pem" \
    -untrusted "$ISSUERS_CERT_DIR/intermediate_ca.pem" \
    "$LEAFS_CERT_DIR/client_signed_by_intermediate.pem" \
    "$LEAFS_CERT_DIR/server_signed_by_intermediate.pem"

cat <<EOF

PKI generated in $OUT_DIR/ :
  private/ : root_key.pem, intermediate_key.pem, client_key.pem, server_key.pem
  certs/   : root_ca.pem, intermediate_ca.pem,
             client_selfsigned.pem, server_selfsigned.pem,
             client_signed_by_root.pem, server_signed_by_root.pem,
             client_signed_by_intermediate.pem, server_signed_by_intermediate.pem
EOF
