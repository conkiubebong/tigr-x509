#!/bin/bash
# Certificates made with the openssl command line, "name<TAB>derhex" per line to stdout.
# Run in WSL or any Linux: bash tests/golden/gen_openssl.sh > tests/corpus/openssl_certs.hex
set -e
T=$(mktemp -d)
cd "$T"
emit() { printf '%s\t%s\n' "$1" "$(openssl x509 -in "$2" -outform DER | od -An -v -tx1 | tr -d " \n")"; }

openssl genrsa -out rsa.key 2048 2>/dev/null
openssl genpkey -algorithm ed25519 -out ed.key
openssl ecparam -name prime256v1 -genkey -noout -out p256.key
openssl ecparam -name secp384r1 -genkey -noout -out p384.key
openssl ecparam -name secp521r1 -genkey -noout -out p521.key

for k in rsa ed p256 p384 p521; do
  openssl req -x509 -new -key $k.key -subj "/CN=openssl $k/O=Test Org/C=US" -days 400 -set_serial 0x1234abcd -out $k.crt 2>/dev/null
  emit openssl_${k}_default $k.crt
done

cat > ext.cnf <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3
prompt = no
string_mask = utf8only
[dn]
CN = full.example
O = Org Ü
OU = Unit
C = DE
ST = Berlin
L = Berlin
emailAddress = admin@full.example
[v3]
basicConstraints = critical,CA:TRUE,pathlen:2
keyUsage = critical,digitalSignature,keyCertSign,cRLSign
extendedKeyUsage = serverAuth,clientAuth,codeSigning,1.2.3.4.5
subjectAltName = DNS:full.example,DNS:*.full.example,IP:192.0.2.9,IP:2001:db8::9,email:a@full.example,URI:https://full.example/x
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
nameConstraints = critical,permitted;DNS:full.example,permitted;IP:10.0.0.0/255.0.0.0,excluded;DNS:bad.full.example,excluded;email:.evil.example
certificatePolicies = 2.23.140.1.2.1,1.2.3.4
crlDistributionPoints = URI:http://crl.full.example/a.crl
authorityInfoAccess = OCSP;URI:http://ocsp.full.example,caIssuers;URI:http://ca.full.example/ca.der
inhibitAnyPolicy = 3
policyConstraints = requireExplicitPolicy:2,inhibitPolicyMapping:1
EOF
for k in rsa ed p256; do
  openssl req -x509 -new -key $k.key -config ext.cnf -days 30 -out ${k}_full.crt 2>/dev/null
  emit openssl_${k}_full ${k}_full.crt
done

# multi-valued RDN and string types
cat > mv.cnf <<'EOF'
[req]
distinguished_name = dn
prompt = no
string_mask = default
x509_extensions = v3
[dn]
CN = multi
[v3]
basicConstraints = CA:FALSE
EOF
openssl req -x509 -new -key ed.key -config mv.cnf -subj "/CN=multi+O=valued/C=US" -multivalue-rdn -days 5 -out mv.crt 2>/dev/null || true
[ -f mv.crt ] && emit openssl_multivalue_rdn mv.crt
openssl req -x509 -new -key p256.key -subj "/CN=T61 café/O=Café Ltd" -days 5 -out utf8.crt -config mv.cnf -nameopt utf8 2>/dev/null && emit openssl_utf8_names utf8.crt

# v1 certificate (no extensions), sha1WithRSA and SHA-512 signatures
openssl req -new -key rsa.key -subj "/CN=v1 cert" -out v1.csr
openssl x509 -req -in v1.csr -signkey rsa.key -sha1 -days 20 -out v1.crt 2>/dev/null
emit openssl_rsa_v1_sha1 v1.crt
openssl x509 -req -in v1.csr -signkey rsa.key -sha512 -days 20 -out v1b.crt 2>/dev/null
emit openssl_rsa_sha512 v1b.crt
openssl x509 -req -in v1.csr -signkey rsa.key -sha256 -sigopt rsa_padding_mode:pss -days 20 -out pss.crt 2>/dev/null && emit openssl_rsa_pss pss.crt

# CA chain
openssl req -x509 -new -key ed.key -subj "/CN=Chain Root" -days 100 -addext "basicConstraints=critical,CA:TRUE,pathlen:1" -addext "keyUsage=critical,keyCertSign,cRLSign" -out chain_root.crt 2>/dev/null
openssl req -new -key p256.key -subj "/CN=Chain Leaf" -addext "subjectAltName=DNS:leaf.chain.example" -out chain_leaf.csr 2>/dev/null
openssl x509 -req -in chain_leaf.csr -CA chain_root.crt -CAkey ed.key -CAcreateserial -days 50 -copy_extensions copy -out chain_leaf.crt 2>/dev/null
emit openssl_chain_root chain_root.crt
emit openssl_chain_leaf chain_leaf.crt
rm -rf "$T"
