#!/usr/bin/env bash
#
# gen-crypto-material.sh — Generates cryptographic material for testing purposes.
#
#   Private keys (RSA 2048)             : root, intermediate, client, server
#   Private key (RSA 4096)              : large (with its public key)
#   Self-signed certificates            : root, intermediate, client, server
#   Certificates signed by root         : intermediate, client, server
#   Certificates signed by intermediate : client, server
#
# Usage : ./gen-crypto-material.sh
#
set -euo pipefail

THIS_DIR="$(cd "$(dirname "$0")" && pwd)"
CRYPTO_DIR="$THIS_DIR/crypto-material"
CERTS_DIR="$THIS_DIR/crypto-material/certs"
KEYS_DIR="$THIS_DIR/crypto-material/keys"
PKI_DIR="$THIS_DIR/crypto-material/pki"
DAYS_ROOT=3650
DAYS_INTERMEDIATE=1825
DAYS_LEAF=730
KEY_BITS=2048

CSR_DIR=$(mktemp -d) || exit 1
trap 'rm -rf "$CSR_DIR"' EXIT

CONF_DIR="$THIS_DIR/configs"

mkdir -p "$CERTS_DIR" "$KEYS_DIR" "$PKI_DIR"
chmod 700 "$KEYS_DIR"

# ---------------------------------------------------------------- clés
echo "== Generating private keys RSA $KEY_BITS =="
for name in root intermediate client server; do
    openssl genrsa -out "$KEYS_DIR/${name}_key.pem" "$KEY_BITS"
done
# keys over 2048 bits change the padding of asymmetric messages
openssl genrsa -out "$KEYS_DIR/large_key.pem" 4096

# ------------------------------------------------- racine (auto-signée)
echo "== root CA (self-signed) =="
openssl req -x509 -new -sha256 \
    -key "$KEYS_DIR/root_key.pem" \
    -out "$CERTS_DIR/root_ca.pem" \
    -days "$DAYS_ROOT" \
    -config "$CONF_DIR/root.cnf"

# ------------------------------------------ intermédiaire (signé racine)
echo "== intermediate CA (signed by root) =="
openssl req -new -sha256 \
    -key "$KEYS_DIR/intermediate_key.pem" \
    -out "$CSR_DIR/intermediate.csr" \
    -config "$CONF_DIR/intermediate.cnf"

openssl x509 -req -sha256 \
    -in "$CSR_DIR/intermediate.csr" \
    -CA "$CERTS_DIR/root_ca.pem" \
    -CAkey "$KEYS_DIR/root_key.pem" \
    -CAcreateserial \
    -out "$CERTS_DIR/intermediate_ca.pem" \
    -days "$DAYS_INTERMEDIATE" \
    -extfile "$CONF_DIR/root.cnf" \
    -extensions v3_intermediate_ca

# ------------------------------------------------------- leaf certificates
# $1 = type (client|server), $2 = conf, $3 = output filename
gen_selfsigned() { # type conf out_name
    echo "== $1 self-signed =="
    openssl req -x509 -new -sha256 \
        -key "$KEYS_DIR/${1}_key.pem" \
        -out "$CERTS_DIR/$3" \
        -days "$DAYS_LEAF" \
        -config "$CONF_DIR/$2"
}

gen_signed() { # type conf issuer_cert issuer_key out_name
    echo "== $1 signed by $4 =="
    openssl req -new -sha256 \
        -key "$KEYS_DIR/${1}_key.pem" \
        -out "$CSR_DIR/$1.csr" \
        -config "$CONF_DIR/$2"

    openssl x509 -req -sha256 \
        -in "$CSR_DIR/$1.csr" \
        -CA "$3" \
        -CAkey "$4" \
        -CAcreateserial \
        -out "$CERTS_DIR/$5" \
        -days "$DAYS_LEAF" \
        -extfile "$CONF_DIR/$2" \
        -extensions v3_req
}

# self-signed
gen_selfsigned client   client.cnf  client_selfsigned.pem
gen_selfsigned server   server.cnf  server_selfsigned.pem

# signed by root
gen_signed client client.cnf "$CERTS_DIR/root_ca.pem"        "$KEYS_DIR/root_key.pem"        client_signed_by_root.pem
gen_signed server server.cnf "$CERTS_DIR/root_ca.pem"        "$KEYS_DIR/root_key.pem"        server_signed_by_root.pem

# signed by intermeditate
gen_signed client client.cnf "$CERTS_DIR/intermediate_ca.pem" "$KEYS_DIR/intermediate_key.pem" client_signed_by_intermediate.pem
gen_signed server server.cnf "$CERTS_DIR/intermediate_ca.pem" "$KEYS_DIR/intermediate_key.pem" server_signed_by_intermediate.pem

# ---------------------------------------------------------------- cleanup CSR

rm -rf "$CSR_DIR"

# ---------------------------------------------------------------- vérification
echo "== Verifying chains =="
openssl verify -CAfile "$CERTS_DIR/root_ca.pem" \
    "$CERTS_DIR/intermediate_ca.pem" \
    "$CERTS_DIR/client_signed_by_root.pem" \
    "$CERTS_DIR/server_signed_by_root.pem"

openssl verify -CAfile "$CERTS_DIR/root_ca.pem" \
    -untrusted "$CERTS_DIR/intermediate_ca.pem" \
    "$CERTS_DIR/client_signed_by_intermediate.pem" \
    "$CERTS_DIR/server_signed_by_intermediate.pem"

# --------------------------------------------------------------- generate DER files
echo "== Converting to DER files =="
for pem in "$CERTS_DIR"/*.pem; do
    der="${pem%.pem}.der"
    openssl x509 -in "$pem" -outform der -out "$der"
done
for pem in "$KEYS_DIR"/*.pem; do
    der="${pem%.pem}.der"
    openssl pkey -in "$pem" -outform der -out "$der"
done

openssl pkey -in "$KEYS_DIR/large_key.pem" -pubout -outform der \
    -out "$KEYS_DIR/large_pub.der"

# PKCS#1 variant of a key, as written by older OpenSSL versions
openssl rsa -in "$KEYS_DIR/client_key.pem" -traditional -outform der \
    -out "$KEYS_DIR/client_key_pkcs1.der"

# --------------------------------------------------------------- prepare PKI structure
# Directory layout and file names of OPC UA Part 12, F.1
# https://reference.opcfoundation.org/specs/OPC-10000-12/f-1
echo "== Preparing PKI =="
rm -rf "$PKI_DIR"
mkdir -p "$PKI_DIR/own/certs" "$PKI_DIR/own/private" \
    "$PKI_DIR/trusted/certs" "$PKI_DIR/trusted/crl" \
    "$PKI_DIR/issuer/certs" "$PKI_DIR/issuer/crl" \
    "$PKI_DIR/rejected/certs"

# <CommonName>-[<Algorithm>-<Thumbprint>]
base_name() { # cert
    local cn thumbprint
    cn=$(openssl x509 -in "$1" -noout -subject -nameopt multiline |
        sed -n 's/^ *commonName *= //p')
    thumbprint=$(openssl x509 -in "$1" -noout -fingerprint -sha1 | cut -d= -f2 | tr -d ':')
    echo "$cn-[RSA-$thumbprint]"
}

add_cert() { # cert folder
    cp "${1%.pem}.der" "$PKI_DIR/$2/$(base_name "$1").der"
}

for name in client server; do
    cert="$CERTS_DIR/${name}_signed_by_root.pem"
    add_cert "$cert" own/certs
    cp "$KEYS_DIR/${name}_key.pem" "$PKI_DIR/own/private/$(base_name "$cert").pem"
done
add_cert "$CERTS_DIR/intermediate_ca.pem" issuer/certs
add_cert "$CERTS_DIR/root_ca.pem" issuer/certs
add_cert "$CERTS_DIR/root_ca.pem" trusted/certs

# --------------------------------------------------------------- synthesis
cat <<EOF

Cryptographic material generated in $CRYPTO_DIR/ :
  keys/   : root_key.pem, intermediate_key.pem, client_key.pem, server_key.pem,
            root_key.der, intermediate_key.der, client_key.der, server_key.der,
            client_key_pkcs1.der, large_key.pem, large_key.der, large_pub.der
  certs/  : root_ca.pem, intermediate_ca.pem,
            client_selfsigned.pem, server_selfsigned.pem,
            client_signed_by_root.pem, server_signed_by_root.pem,
            client_signed_by_intermediate.pem, server_signed_by_intermediate.pem,
            root_ca.der, intermediate_ca.der,
            client_selfsigned.der, server_selfsigned.der,
            client_signed_by_root.der, server_signed_by_root.der,
            client_signed_by_intermediate.der, server_signed_by_intermediate.der
  pki/    : own/ (client, server), trusted/ (root), issuer/ (root, intermediate)
EOF
