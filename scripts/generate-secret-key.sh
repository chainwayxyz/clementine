#!/usr/bin/env bash
# Generates a secp256k1 key and prints it as SECRET_KEY, with its x-only public key as XONLY_PK
# for ALLOWLIST_KEYS. Needs openssl.
set -euo pipefail

# The key is an RFC 5915 ECPrivateKey of fixed layout, read here as hex (2 characters per byte):
#   0..13    30 74 02 01 01 04 20     SEQUENCE, version 1, OCTET STRING of 32 bytes
#   14..77   secret                   SECRET_KEY
#   78..107  a0 07 06 05 2b8104000a   [0] curve OID secp256k1
#            a1 44 03 42 00 04        [1] BIT STRING, uncompressed point
#   108..171 x                        XONLY_PK, the BIP340 x-only key
#   172..235 y
der=$(openssl ecparam -name secp256k1 -genkey -noout -outform DER | od -An -v -tx1 | tr -d ' \n')
if [[ ${der:0:14} != 30740201010420 || ${der:78:30} != a00706052b8104000aa14403420004 ]]; then
  echo "Unexpected openssl key encoding" >&2
  exit 1
fi
echo "SECRET_KEY=${der:14:64}"
echo "XONLY_PK=${der:108:64}"
