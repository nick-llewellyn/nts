#!/bin/sh
# Runs android/.../RevocationCheck.kt and AndroidCertVerifier.kt on a desktop
# JVM against OpenSSL-generated X.509 chains, CRLs (including RFC 5280
# IssuingDistributionPoint shards), stapled/live OCSP responses, and a local
# HTTP server simulating stalls, trickle feeds, redirects, and size caps.
#
# RevocationCheck.kt is compiled unmodified using only standard Java APIs.
# AndroidCertVerifier.kt is compiled unmodified against minimal stubs of
# android.net.http.X509TrustManagerExtensions, android.os.SystemClock,
# android.util.Log, and an AndroidCAStore KeyStore provider.
#
# Requires: a JDK, kotlinc, and openssl.
# Run locally:  sh tool/test_revocation_check.sh
set -eu

REPO_ROOT=$(git rev-parse --show-toplevel)
WORK_DIR=$(mktemp -d 2>/dev/null || mktemp -d -t ntscrl)
trap 'rm -rf "$WORK_DIR"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cd "$WORK_DIR"

cat > ca.cnf <<'EOF'
[req]
distinguished_name = dn
[dn]
[ca]
default_ca = crl
[crl]
database = index.txt
default_md = sha256
default_crl_days = 1
[crl_rsa]
database = rsa_index.txt
default_md = sha256
default_crl_days = 2
[crl_unknown]
database = unknown_index.txt
default_md = sha256
default_crl_days = 2
[crl_idp_match]
database = index.txt
default_md = sha256
default_crl_days = 2
crl_extensions = ext_idp_match
[ext_idp_match]
issuingDistributionPoint = critical, @idp_match_sect
[idp_match_sect]
fullname = @idp_match_uris
onlyuser = TRUE
[idp_match_uris]
URI.0 = http://crl.test/idp-clean
URI.1 = http://crl.test/idp-revoked
[crl_idp_wrong]
database = index.txt
default_md = sha256
default_crl_days = 2
crl_extensions = ext_idp_wrong
[ext_idp_wrong]
issuingDistributionPoint = critical, @idp_wrong_sect
[idp_wrong_sect]
fullname = URI:http://crl.test/other-shard
onlyuser = TRUE
[crl_idp_ca_only]
database = index.txt
default_md = sha256
default_crl_days = 2
crl_extensions = ext_idp_ca_only
[ext_idp_ca_only]
issuingDistributionPoint = critical, @idp_ca_only_sect
[idp_ca_only_sect]
onlyCA = TRUE
[crl_idp_mirror]
database = index.txt
default_md = sha256
default_crl_days = 2
crl_extensions = ext_idp_mirror
[ext_idp_mirror]
issuingDistributionPoint = critical, @idp_mirror_sect
[idp_mirror_sect]
fullname = URI:http://crl.test/dp-mirror-a-503
onlyuser = TRUE
[crl_idp_overlap_c]
database = index.txt
default_md = sha256
default_crl_days = 2
crl_extensions = ext_idp_overlap_c
[ext_idp_overlap_c]
issuingDistributionPoint = critical, @idp_overlap_c_sect
[idp_overlap_c_sect]
fullname = URI:http://crl.test/dp-overlap-c-503
onlyuser = TRUE
[crl_idp_ldap]
database = index.txt
default_md = sha256
default_crl_days = 2
crl_extensions = ext_idp_ldap
[ext_idp_ldap]
issuingDistributionPoint = critical, @idp_ldap_sect
[idp_ldap_sect]
fullname = @idp_ldap_uris
onlyuser = TRUE
[idp_ldap_uris]
URI.0 = ldap://LDAP.TEST:389/cn=ca,dc=test
[crl_idp_http_userinfo]
database = index.txt
default_md = sha256
default_crl_days = 2
crl_extensions = ext_idp_http_userinfo
[ext_idp_http_userinfo]
issuingDistributionPoint = critical, @idp_http_userinfo_sect
[idp_http_userinfo_sect]
fullname = URI:http://partition-b@crl.test/userinfo-http
onlyuser = TRUE
[crl_idp_ftp_userinfo]
database = index.txt
default_md = sha256
default_crl_days = 2
crl_extensions = ext_idp_ftp_userinfo
[ext_idp_ftp_userinfo]
issuingDistributionPoint = critical, @idp_ftp_userinfo_sect
[idp_ftp_userinfo_sect]
fullname = URI:ftp://partition-b@crl.test/userinfo-ftp
onlyuser = TRUE
[crl_idp_rfc822]
database = index.txt
default_md = sha256
default_crl_days = 2
crl_extensions = ext_idp_rfc822
[ext_idp_rfc822]
issuingDistributionPoint = critical, @idp_rfc822_sect
[idp_rfc822_sect]
fullname = email:Status@ca.test
onlyuser = TRUE
[crl_unknown_crit]
database = index.txt
default_md = sha256
default_crl_days = 2
crl_extensions = ext_unknown_crit
[ext_unknown_crit]
1.2.3.4.5.6.7 = critical,ASN1:UTF8String:unsupported
[issuer]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
[issuer_no_crlsign]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign
[ocsp_signer]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,OCSPSigning
[direct_leaf]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
EOF

new_key() { openssl ecparam -name prime256v1 -genkey -noout -out "$1.key"; }
# issue <name> <issuer> <serial> <extension section> [extra openssl x509 args...]
issue() {
  name=$1; iss=$2; ser=$3; ext=$4; shift 4
  openssl req -new -config ca.cnf -key "$name.key" -subj "/CN=$name" -out "$name.csr"
  openssl x509 -req -in "$name.csr" -CA "$iss.pem" -CAkey "$iss.key" \
    -set_serial "$ser" -days 2 -sha256 -extfile ca.cnf -extensions "$ext" "$@" \
    -out "$name.pem" 2>/dev/null
}

new_key root
openssl req -x509 -new -config ca.cnf -extensions issuer -key root.key \
  -subj /CN=system-root -days 5 -sha256 -out root.pem

new_key user_root
openssl req -x509 -new -config ca.cnf -extensions issuer -key user_root.key \
  -subj /CN=user-root -days 5 -sha256 -out user_root.pem

new_key direct_user_leaf
openssl req -x509 -new -config ca.cnf -extensions direct_leaf -key direct_user_leaf.key \
  -subj /CN=direct-user-leaf -days 5 -sha256 -out direct_user_leaf.pem

new_key direct_sys_leaf
openssl req -x509 -new -config ca.cnf -extensions direct_leaf -key direct_sys_leaf.key \
  -subj /CN=direct-sys-leaf -days 5 -sha256 -out direct_sys_leaf.pem

new_key other_ca
openssl req -x509 -new -config ca.cnf -extensions issuer -key other_ca.key \
  -subj /CN=other-ca -days 5 -sha256 -out other_ca.pem

new_key unknown_root
openssl req -x509 -new -config ca.cnf -extensions issuer -key unknown_root.key \
  -subj /CN=unknown-root -days 5 -sha256 -out unknown_root.pem

new_key intermediate
issue intermediate root 2 issuer

new_key no_crlsign_ca
issue no_crlsign_ca root 3 issuer_no_crlsign

new_key user_inter
issue user_inter user_root 4 issuer

new_key unknown_inter
issue unknown_inter unknown_root 5 issuer

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa_inter.key 2>/dev/null
issue rsa_inter root 6 issuer

# RSA leaf with digitalSignature-only KeyUsage (typical TLS 1.3 RSA leaf)
# to verify authType derivation selects ECDHE_RSA rather than static RSA,
# plus dual TLS 1.2/1.3 RSA leaf and negative KeyUsage leaves (RSA
# keyEncipherment-only and EC keyAgreement-only) that must be rejected for
# TLS 1.3 even with serverAuth EKU and a valid chain/CRL.
cat >> ca.cnf <<'EOF'
[rsa-leaf]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
crlDistributionPoints = URI:http://crl.test/clean
[rsa-dual-ku]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
crlDistributionPoints = URI:http://crl.test/clean
[key-enc-only]
basicConstraints = CA:FALSE
keyUsage = critical, keyEncipherment
extendedKeyUsage = serverAuth
crlDistributionPoints = URI:http://crl.test/clean
[ec-key-agree-only]
basicConstraints = CA:FALSE
keyUsage = critical, keyAgreement
extendedKeyUsage = serverAuth
crlDistributionPoints = URI:http://crl.test/clean
EOF
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa-leaf.key 2>/dev/null
issue rsa-leaf intermediate 99 rsa-leaf
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa-dual-ku.key 2>/dev/null
issue rsa-dual-ku intermediate 98 rsa-dual-ku
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out key-enc-only.key 2>/dev/null
issue key-enc-only intermediate 97 key-enc-only
new_key ec-key-agree-only
issue ec-key-agree-only intermediate 96 ec-key-agree-only

# Leaf certificates with CRL distribution points.
serial=100
for leaf in clean revoked missing idp-clean idp-revoked idp-wrong idp-ca-only \
  unknown-crit noncrit-delta bad-sig reversed-dates equal-dates late-503 redirect-ok redirect-loop redirect-file \
  oversized-hdr oversized-chunked trickle slow-drip slow-sf mixed-sf mixed-sf2 sleep-wait expire-mid-fetch \
  no-crlsign-leaf user-missing client-eku \
  unknown-revoked pss-sha1 pss-mgf1-sha1 pss-sha256 \
  stall0 stall1 stall2 stall3 stall4 stall5 stall6 stall7 stall8 stall9 stall10 stall11; do
  serial=$((serial + 1))
  case "$leaf" in
    revoked) revoked_serial=$(printf '%X' "$serial") ;;
    idp-revoked) idp_revoked_serial=$(printf '%X' "$serial") ;;
    unknown-revoked) unknown_revoked_serial=$(printf '%X' "$serial") ;;
  esac
  eku_line="extendedKeyUsage = serverAuth"
  [ "$leaf" != client-eku ] || eku_line="extendedKeyUsage = clientAuth"
  printf '[%s]\n%s\ncrlDistributionPoints = URI:http://crl.test/%s\n' \
    "$leaf" "$eku_line" "$leaf" >> ca.cnf
  new_key "$leaf"
  iss=intermediate
  case "$leaf" in
    no-crlsign-leaf) iss=no_crlsign_ca ;;
    user-missing) iss=user_inter ;;
    unknown-revoked) iss=unknown_inter ;;
    pss-sha1|pss-mgf1-sha1|pss-sha256) iss=rsa_inter ;;
  esac
  issue "$leaf" "$iss" "$serial" "$leaf"
done

# Failover leaf with two CRL URLs (first fails with 503, second succeeds).
serial=$((serial + 1))
cat >> ca.cnf <<'EOF'
[failover]
extendedKeyUsage = serverAuth
crlDistributionPoints = URI:http://crl.test/fail-503, URI:http://crl.test/clean
EOF
new_key failover
issue failover intermediate "$serial" failover

# Single DistributionPoint with two mirror URIs [dp-mirror-a-503, dp-mirror-b]
# where the CRL's IDP names ONLY dp-mirror-a-503 (valid per RFC 5280 §6.3.3).
serial=$((serial + 1))
cat >> ca.cnf <<'EOF'
[dp-mirror-failover]
extendedKeyUsage = serverAuth
crlDistributionPoints = dp_mirror_one_sect
[dp_mirror_one_sect]
fullname = @dp_mirror_uris
[dp_mirror_uris]
URI.0 = http://crl.test/dp-mirror-a-503
URI.1 = http://crl.test/dp-mirror-b
EOF
new_key dp-mirror-failover
issue dp-mirror-failover intermediate "$serial" dp-mirror-failover

# Two DISTINCT DistributionPoints (DP1=[dp-mirror-a-503], DP2=[dp-mirror-b]):
# CRL fetched from DP2 has IDP naming only dp-mirror-a-503, which MUST NOT
# match across distinct distribution points.
serial=$((serial + 1))
cat >> ca.cnf <<'EOF'
[dp-two-shards]
extendedKeyUsage = serverAuth
crlDistributionPoints = dp_shard1_sect, dp_shard2_sect
[dp_shard1_sect]
fullname = URI:http://crl.test/dp-mirror-a-503
[dp_shard2_sect]
fullname = URI:http://crl.test/dp-mirror-b
EOF
new_key dp-two-shards
issue dp-two-shards intermediate "$serial" dp-two-shards

# Overlapping DistributionPoints: DP1=[dp-overlap-a-503, dp-overlap-b] and
# DP2=[dp-overlap-b, dp-overlap-c-503]. Mirror B serves a CRL whose IDP names
# ONLY dp-overlap-c-503 (valid under DP2's scope even though B also appeared
# in DP1).
serial=$((serial + 1))
cat >> ca.cnf <<'EOF'
[dp-overlap]
extendedKeyUsage = serverAuth
crlDistributionPoints = dp_ov1_sect, dp_ov2_sect
[dp_ov1_sect]
fullname = @dp_ov1_uris
[dp_ov1_uris]
URI.0 = http://crl.test/dp-overlap-a-503
URI.1 = http://crl.test/dp-overlap-b
[dp_ov2_sect]
fullname = @dp_ov2_uris
[dp_ov2_uris]
URI.0 = http://crl.test/dp-overlap-b
URI.1 = http://crl.test/dp-overlap-c-503
EOF
new_key dp-overlap
issue dp-overlap intermediate "$serial" dp-overlap

# Multiple DPs carrying scheme/host-casing and default-port variants of the
# same URL must share one canonical identity in dedup/cache/MAX_URLS.
serial=$((serial + 1))
cat >> ca.cnf <<'EOF'
[url-variants]
extendedKeyUsage = serverAuth
crlDistributionPoints = uv1, uv2, uv3, uv4, uv5, uv6
[uv1]
fullname = URI:http://crl.test/fail-503
[uv2]
fullname = URI:http://CRL.TEST/fail-503
[uv3]
fullname = URI:http://crl.test:80/fail-503
[uv4]
fullname = URI:HTTP://Crl.Test:80/fail-503
[uv5]
fullname = URI:http://cRl.tEsT/fail-503
[uv6]
fullname = URI:http://crl.test/clean
EOF
new_key url-variants
issue url-variants intermediate "$serial" url-variants

# Mixed-scheme DP (HTTP mirror + LDAP scope name) where the downloaded CRL's
# IDP names ONLY the LDAP URI (both clean and revoked leaves).
for leaf in mixed-ldap-clean mixed-ldap-revoked; do
  serial=$((serial + 1))
  [ "$leaf" != mixed-ldap-revoked ] || mixed_ldap_revoked_serial=$(printf '%X' "$serial")
  cat >> ca.cnf <<EOF
[$leaf]
extendedKeyUsage = serverAuth
crlDistributionPoints = ${leaf}_sect
[${leaf}_sect]
fullname = @${leaf}_uris
[${leaf}_uris]
URI.0 = http://crl.test/mixed-ldap
URI.1 = ldap://ldap.test/cn=ca,dc=test
EOF
  new_key "$leaf"
  issue "$leaf" intermediate "$serial" "$leaf"
done

# Mixed HTTP + directoryName DP (CN=Corp CA as UTF8String) matched against a
# CRL whose IDP encodes CN=corp  ca as PrintableString (canonical DN match).
serial=$((serial + 1))
cat >> ca.cnf <<'EOF'
[dir-equiv]
extendedKeyUsage = serverAuth
crlDistributionPoints = dir_equiv_sect
[dir_equiv_sect]
fullname = @dir_equiv_names
[dir_equiv_names]
URI.0 = http://crl.test/dir-equiv
dirName.0 = dir_equiv_dn
[dir_equiv_dn]
CN = Corp CA
EOF
new_key dir-equiv
issue dir-equiv intermediate "$serial" dir-equiv

# HTTP and mixed HTTP/FTP userinfo scope-collision and exact-match leaves:
# partition-a must NOT match a CRL scoped to partition-b, while partition-b
# with host-case/default-port differences MUST match.
serial=$((serial + 1))
cat >> ca.cnf <<'EOF'
[userinfo-http-mismatch]
extendedKeyUsage = serverAuth
crlDistributionPoints = URI:http://partition-a@crl.test/userinfo-http
EOF
new_key userinfo-http-mismatch
issue userinfo-http-mismatch intermediate "$serial" userinfo-http-mismatch

serial=$((serial + 1))
cat >> ca.cnf <<'EOF'
[userinfo-http-match]
extendedKeyUsage = serverAuth
crlDistributionPoints = URI:http://partition-b@CRL.TEST:80/userinfo-http
EOF
new_key userinfo-http-match
issue userinfo-http-match intermediate "$serial" userinfo-http-match

serial=$((serial + 1))
cat >> ca.cnf <<'EOF'
[userinfo-ftp-mismatch]
extendedKeyUsage = serverAuth
crlDistributionPoints = userinfo_ftp_mismatch_sect
[userinfo_ftp_mismatch_sect]
fullname = @userinfo_ftp_mismatch_uris
[userinfo_ftp_mismatch_uris]
URI.0 = http://crl.test/userinfo-ftp
URI.1 = ftp://partition-a@crl.test/userinfo-ftp
EOF
new_key userinfo-ftp-mismatch
issue userinfo-ftp-mismatch intermediate "$serial" userinfo-ftp-mismatch

serial=$((serial + 1))
cat >> ca.cnf <<'EOF'
[userinfo-ftp-match]
extendedKeyUsage = serverAuth
crlDistributionPoints = userinfo_ftp_match_sect
[userinfo_ftp_match_sect]
fullname = @userinfo_ftp_match_uris
[userinfo_ftp_match_uris]
URI.0 = http://crl.test/userinfo-ftp
URI.1 = ftp://partition-b@CRL.TEST:21/userinfo-ftp
EOF
new_key userinfo-ftp-match
issue userinfo-ftp-match intermediate "$serial" userinfo-ftp-match

# Mixed HTTP + rfc822Name DP: domain case is ASCII case-insensitive per
# RFC 5280 §7.5 (Status@CA.TEST matches Status@ca.test), while local-part
# case is preserved (status@ca.test must NOT match Status@ca.test).
for leaf in mixed-rfc822-clean mixed-rfc822-revoked; do
  serial=$((serial + 1))
  [ "$leaf" != mixed-rfc822-revoked ] || mixed_rfc822_revoked_serial=$(printf '%X' "$serial")
  cat >> ca.cnf <<EOF
[$leaf]
extendedKeyUsage = serverAuth
crlDistributionPoints = ${leaf}_sect
[${leaf}_sect]
fullname = @${leaf}_names
[${leaf}_names]
URI.0 = http://crl.test/mixed-rfc822
email.0 = Status@CA.TEST
EOF
  new_key "$leaf"
  issue "$leaf" intermediate "$serial" "$leaf"
done

serial=$((serial + 1))
cat >> ca.cnf <<'EOF'
[mixed-rfc822-local-mismatch]
extendedKeyUsage = serverAuth
crlDistributionPoints = mixed_rfc822_local_mismatch_sect
[mixed_rfc822_local_mismatch_sect]
fullname = @mixed_rfc822_local_mismatch_names
[mixed_rfc822_local_mismatch_names]
URI.0 = http://crl.test/mixed-rfc822
email.0 = status@ca.test
EOF
new_key mixed-rfc822-local-mismatch
issue mixed-rfc822-local-mismatch intermediate "$serial" mixed-rfc822-local-mismatch

# CA-flagged TLS leaf pointing at an onlyContainsUserCerts CRL (must reject).
serial=$((serial + 1))
cat >> ca.cnf <<'EOF'
[ca-leaf-user-crl]
basicConstraints = critical, CA:TRUE
extendedKeyUsage = serverAuth
crlDistributionPoints = URI:http://crl.test/idp-clean
EOF
new_key ca-leaf-user-crl
issue ca-leaf-user-crl intermediate "$serial" ca-leaf-user-crl

# CA-flagged TLS leaves pointing at an onlyContainsCACerts CRL (applicable scope).
for leaf in ca-leaf-ca-crl-clean ca-leaf-ca-crl-revoked; do
  serial=$((serial + 1))
  [ "$leaf" != ca-leaf-ca-crl-revoked ] || ca_leaf_revoked_serial=$(printf '%X' "$serial")
  cat >> ca.cnf <<EOF
[$leaf]
basicConstraints = critical, CA:TRUE
extendedKeyUsage = serverAuth
crlDistributionPoints = URI:http://crl.test/idp-ca-only
EOF
  new_key "$leaf"
  issue "$leaf" intermediate "$serial" "$leaf"
done

# CA-flagged TLS leaves with AIA OCSP (verifies OCSP is NOT skipped for CA:TRUE leaves).
for leaf in ca-leaf-ocsp-good ca-leaf-ocsp-revoked ca-leaf-ocsp-corrupt; do
  serial=$((serial + 1))
  case "$leaf" in
    ca-leaf-ocsp-good) ca_leaf_ocsp_good_serial=$(printf '%X' "$serial") ;;
    ca-leaf-ocsp-revoked) ca_leaf_ocsp_revoked_serial=$(printf '%X' "$serial") ;;
  esac
  cat >> ca.cnf <<EOF
[$leaf]
basicConstraints = critical, CA:TRUE
extendedKeyUsage = serverAuth
authorityInfoAccess = OCSP;URI:http://crl.test/$leaf
EOF
  new_key "$leaf"
  issue "$leaf" intermediate "$serial" "$leaf"
done

# Equivalent-DN OCSP issuer pair: `equiv_inter` carries PrintableString
# "Equiv CA" while leaves issued with `equiv_inter.key` carry UTF8String
# "equiv  ca" as their issuer DN (same canonical X.500 name, different DER).
cat > equiv_printable.cnf <<'EOF'
[req]
distinguished_name = dn
prompt = no
string_mask = pkix
[dn]
CN = Equiv CA
EOF
cat > equiv_utf8.cnf <<'EOF'
[req]
distinguished_name = dn
prompt = no
string_mask = utf8only
[dn]
CN = equiv  ca
EOF
new_key equiv_inter
openssl req -new -config equiv_printable.cnf -key equiv_inter.key -out equiv_inter.csr
openssl x509 -req -in equiv_inter.csr -CA root.pem -CAkey root.key \
  -set_serial 7 -days 4 -sha256 -extfile ca.cnf -extensions issuer \
  -out equiv_inter.pem 2>/dev/null
openssl req -new -config equiv_utf8.cnf -key equiv_inter.key -out equiv_inter_utf8.csr
openssl x509 -req -in equiv_inter_utf8.csr -CA root.pem -CAkey root.key \
  -set_serial 8 -days 4 -sha256 -extfile ca.cnf -extensions issuer \
  -out equiv_inter_utf8.pem 2>/dev/null

new_key equiv_ocsp_signer
issue equiv_ocsp_signer equiv_inter 9 ocsp_signer

for leaf in ocsp-equiv-good ocsp-equiv-revoked; do
  serial=$((serial + 1))
  case "$leaf" in
    ocsp-equiv-good) ocsp_equiv_good_serial=$(printf '%X' "$serial") ;;
    ocsp-equiv-revoked) ocsp_equiv_revoked_serial=$(printf '%X' "$serial") ;;
  esac
  printf '[%s]\nextendedKeyUsage = serverAuth\nauthorityInfoAccess = OCSP;URI:http://crl.test/%s\n' \
    "$leaf" "$leaf" >> ca.cnf
  new_key "$leaf"
  openssl req -new -config ca.cnf -key "$leaf.key" -subj "/CN=$leaf" -out "$leaf.csr"
  openssl x509 -req -in "$leaf.csr" -CA equiv_inter_utf8.pem -CAkey equiv_inter.key \
    -set_serial "$serial" -days 2 -sha256 -extfile ca.cnf -extensions "$leaf" \
    -out "$leaf.pem" 2>/dev/null
done

# Clean leaf pointing at a CRL carrying an unknown critical entry extension
# on an unrelated revoked serial (must reject for every leaf per RFC 5280 §5.3).
serial=$((serial + 1))
cat >> ca.cnf <<'EOF'
[entry-crit]
extendedKeyUsage = serverAuth
crlDistributionPoints = URI:http://crl.test/entry-crit
EOF
new_key entry-crit
issue entry-crit intermediate "$serial" entry-crit

# Indirect / reason-restricted DP leaf (must be skipped -> unavailable).
serial=$((serial + 1))
cat >> ca.cnf <<'EOF'
[reasons-dp]
extendedKeyUsage = serverAuth
crlDistributionPoints = reasons_dp_sect
[reasons_dp_sect]
fullname = URI:http://crl.test/clean
reasons = keyCompromise
EOF
new_key reasons-dp
issue reasons-dp intermediate "$serial" reasons-dp

# Leaf with no CRL and no OCSP.
serial=$((serial + 1))
cat >> ca.cnf <<'EOF'
[no-rev-info]
extendedKeyUsage = serverAuth
EOF
new_key no-rev-info
issue no-rev-info intermediate "$serial" no-rev-info

# OCSP-only leaves (no CRL DP, only AIA OCSP pointing to local server).
for leaf in ocsp-good ocsp-revoked ocsp-stall staple-leaf; do
  serial=$((serial + 1))
  case "$leaf" in
    ocsp-good) ocsp_good_serial=$(printf '%X' "$serial") ;;
    ocsp-revoked) ocsp_revoked_serial=$(printf '%X' "$serial") ;;
    staple-leaf) staple_serial=$(printf '%X' "$serial") ;;
  esac
  printf '[%s]\nextendedKeyUsage = serverAuth\nauthorityInfoAccess = OCSP;URI:http://crl.test/%s\n' \
    "$leaf" "$leaf" >> ca.cnf
  new_key "$leaf"
  issue "$leaf" intermediate "$serial" "$leaf"
done

# Dual-endpoint leaves (CRL returns 503, AIA OCSP is reachable or stalled).
for leaf in both-crl-fail-ocsp-good both-crl-fail-ocsp-revoked both-crl-fail-ocsp-stall; do
  serial=$((serial + 1))
  ocsp_path=$leaf
  case "$leaf" in
    both-crl-fail-ocsp-good) both_good_serial=$(printf '%X' "$serial") ;;
    both-crl-fail-ocsp-revoked) both_revoked_serial=$(printf '%X' "$serial") ;;
    both-crl-fail-ocsp-stall) ocsp_path=ocsp-stall ;;
  esac
  printf '[%s]\nextendedKeyUsage = serverAuth\ncrlDistributionPoints = URI:http://crl.test/fail-503\nauthorityInfoAccess = OCSP;URI:http://crl.test/%s\n' \
    "$leaf" "$ocsp_path" >> ca.cnf
  new_key "$leaf"
  issue "$leaf" intermediate "$serial" "$leaf"
done

# Build CA databases for CRL and OCSP generation.
cat > index.txt <<EOF
V	491231235959Z		$ocsp_good_serial	unknown	/CN=ocsp-good
R	491231235959Z	240101000000Z	$revoked_serial	unknown	/CN=revoked
R	491231235959Z	240101000000Z	$idp_revoked_serial	unknown	/CN=idp-revoked
R	491231235959Z	240101000000Z	$ocsp_revoked_serial	unknown	/CN=ocsp-revoked
V	491231235959Z		$staple_serial	unknown	/CN=staple-leaf
V	491231235959Z		$both_good_serial	unknown	/CN=both-crl-fail-ocsp-good
R	491231235959Z	240101000000Z	$both_revoked_serial	unknown	/CN=both-crl-fail-ocsp-revoked
R	491231235959Z	240101000000Z	$mixed_ldap_revoked_serial	unknown	/CN=mixed-ldap-revoked
R	491231235959Z	240101000000Z	$mixed_rfc822_revoked_serial	unknown	/CN=mixed-rfc822-revoked
R	491231235959Z	240101000000Z	$ca_leaf_revoked_serial	unknown	/CN=ca-leaf-ca-crl-revoked
V	491231235959Z		$ca_leaf_ocsp_good_serial	unknown	/CN=ca-leaf-ocsp-good
R	491231235959Z	240101000000Z	$ca_leaf_ocsp_revoked_serial	unknown	/CN=ca-leaf-ocsp-revoked
EOF
cat > equiv_index.txt <<EOF
V	491231235959Z		$ocsp_equiv_good_serial	unknown	/CN=ocsp-equiv-good
R	491231235959Z	240101000000Z	$ocsp_equiv_revoked_serial	unknown	/CN=ocsp-equiv-revoked
EOF
: > rsa_index.txt
cat > unknown_index.txt <<EOF
R	491231235959Z	240101000000Z	$unknown_revoked_serial	unknown	/CN=unknown-revoked
EOF

openssl ca -gencrl -config ca.cnf -name crl -keyfile intermediate.key \
  -cert intermediate.pem -out intermediate.crl 2>/dev/null
openssl crl -in intermediate.crl -outform DER -out intermediate.crl.der 2>/dev/null
openssl ca -gencrl -config ca.cnf -name crl -keyfile other_ca.key \
  -cert other_ca.pem -out other_ca.crl 2>/dev/null
openssl ca -gencrl -config ca.cnf -name crl -keyfile no_crlsign_ca.key \
  -cert no_crlsign_ca.pem -out no_crlsign_ca.crl 2>/dev/null
openssl ca -gencrl -config ca.cnf -name crl_idp_match -keyfile intermediate.key \
  -cert intermediate.pem -out idp_match.crl 2>/dev/null
openssl ca -gencrl -config ca.cnf -name crl_idp_wrong -keyfile intermediate.key \
  -cert intermediate.pem -out idp_wrong.crl 2>/dev/null
openssl ca -gencrl -config ca.cnf -name crl_idp_ca_only -keyfile intermediate.key \
  -cert intermediate.pem -out idp_ca_only.crl 2>/dev/null
openssl ca -gencrl -config ca.cnf -name crl_idp_mirror -keyfile intermediate.key \
  -cert intermediate.pem -out idp_mirror.crl 2>/dev/null
openssl ca -gencrl -config ca.cnf -name crl_idp_overlap_c -keyfile intermediate.key \
  -cert intermediate.pem -out idp_overlap_c.crl 2>/dev/null
openssl ca -gencrl -config ca.cnf -name crl_idp_ldap -keyfile intermediate.key \
  -cert intermediate.pem -out idp_ldap.crl 2>/dev/null
openssl ca -gencrl -config ca.cnf -name crl_idp_http_userinfo -keyfile intermediate.key \
  -cert intermediate.pem -out idp_http_userinfo.crl 2>/dev/null
openssl ca -gencrl -config ca.cnf -name crl_idp_ftp_userinfo -keyfile intermediate.key \
  -cert intermediate.pem -out idp_ftp_userinfo.crl 2>/dev/null
openssl ca -gencrl -config ca.cnf -name crl_idp_rfc822 -keyfile intermediate.key \
  -cert intermediate.pem -out idp_rfc822.crl 2>/dev/null
openssl ca -gencrl -config ca.cnf -name crl_unknown_crit -keyfile intermediate.key \
  -cert intermediate.pem -out unknown_crit.crl 2>/dev/null

# Build a cryptographically valid DER CRL signed by intermediate.key whose
# revoked entry (serial 0x9999, distinct from clean leaf) carries an unknown
# critical CRL entry extension (OID 1.2.3.4.5.6.8).
openssl pkcs8 -topk8 -nocrypt -in intermediate.key -outform DER -out intermediate.pk8 2>/dev/null
openssl ca -gencrl -config ca.cnf -name crl_unknown -keyfile unknown_inter.key \
  -cert unknown_inter.pem -out unknown_inter.crl 2>/dev/null

# RSASSA-PSS CRLs: weak SHA-1, weak MGF1-SHA-1, and strong SHA-256.
openssl ca -gencrl -config ca.cnf -name crl_rsa -keyfile rsa_inter.key \
  -cert rsa_inter.pem -md sha1 -sigopt rsa_padding_mode:pss \
  -sigopt rsa_pss_saltlen:digest -sigopt rsa_mgf1_md:sha1 \
  -out pss_sha1.crl 2>/dev/null
openssl ca -gencrl -config ca.cnf -name crl_rsa -keyfile rsa_inter.key \
  -cert rsa_inter.pem -md sha256 -sigopt rsa_padding_mode:pss \
  -sigopt rsa_pss_saltlen:digest -sigopt rsa_mgf1_md:sha1 \
  -out pss_mgf1_sha1.crl 2>/dev/null
openssl ca -gencrl -config ca.cnf -name crl_rsa -keyfile rsa_inter.key \
  -cert rsa_inter.pem -md sha256 -sigopt rsa_padding_mode:pss \
  -sigopt rsa_pss_saltlen:digest -sigopt rsa_mgf1_md:sha256 \
  -out pss_sha256.crl 2>/dev/null

# Generate real DER OCSP responses for good, revoked, and stapled tests.
gen_ocsp() {
  cert_name=$1; out_der=$2; idx_file=$3; nmin=${4:-60}
  openssl ocsp -issuer intermediate.pem -cert "$cert_name.pem" -no_nonce -reqout req.der 2>/dev/null
  openssl ocsp -index "$idx_file" -rsigner intermediate.pem -rkey intermediate.key \
    -CA intermediate.pem -reqin req.der -nmin "$nmin" -respout "$out_der" 2>/dev/null
}
gen_ocsp ocsp-good ocsp_good.der index.txt 60
gen_ocsp ocsp-revoked ocsp_revoked.der index.txt 60
gen_ocsp staple-leaf staple_good.der index.txt 60
gen_ocsp ca-leaf-ocsp-good ca_leaf_staple_good.der index.txt 60
gen_ocsp ca-leaf-ocsp-revoked ca_leaf_staple_revoked.der index.txt 60
# Revoked staple for staple-leaf using a separate index marking staple_serial revoked.
printf 'R\t491231235959Z\t240101000000Z\t%s\tunknown\t/CN=staple-leaf\n' \
  "$staple_serial" > index_staple_rev.txt
gen_ocsp staple-leaf staple_revoked.der index_staple_rev.txt 60

# Equivalent-DN OCSP staples (RFC 6960 §4.1.1 hashes leaf.issuer DER):
# good signed by delegated OCSPSigning responder, revoked signed by CA,
# and untrusted signed by unrelated other_ca (must reject).
openssl ocsp -issuer equiv_inter.pem -cert ocsp-equiv-good.pem -no_nonce -reqout req_equiv_good.der 2>/dev/null
openssl ocsp -index equiv_index.txt -rsigner equiv_ocsp_signer.pem -rkey equiv_ocsp_signer.key \
  -CA equiv_inter_utf8.pem -reqin req_equiv_good.der -nmin 60 -respout equiv_staple_good_deleg.der 2>/dev/null
openssl ocsp -index equiv_index.txt -rsigner other_ca.pem -rkey other_ca.key \
  -CA equiv_inter_utf8.pem -reqin req_equiv_good.der -nmin 60 -respout equiv_staple_untrusted.der 2>/dev/null
openssl ocsp -issuer equiv_inter.pem -cert ocsp-equiv-revoked.pem -no_nonce -reqout req_equiv_rev.der 2>/dev/null
openssl ocsp -index equiv_index.txt -rsigner equiv_inter.pem -rkey equiv_inter.key \
  -CA equiv_inter_utf8.pem -reqin req_equiv_rev.der -nmin 60 -respout equiv_staple_rev_ca.der 2>/dev/null

# Stubs for Android-only APIs used by AndroidCertVerifier.kt so both Kotlin
# source files compile and run unmodified on the desktop JVM.
cat > AndroidStubs.kt <<'EOF'
package android.util
object Log {
    fun w(tag: String, message: String): Int = 0
    fun e(tag: String, message: String): Int = 0
}
EOF

cat > SystemClockStubs.kt <<'EOF'
package android.os
object SystemClock {
    @Volatile var offsetMs: Long = 0L
    fun elapsedRealtime(): Long = System.nanoTime() / 1_000_000L + offsetMs
}
EOF

cat > TrustManagerStubs.kt <<'EOF'
package android.net.http
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.X509TrustManager

class X509TrustManagerExtensions(private val tm: X509TrustManager) {
    fun checkServerTrusted(
        chain: Array<X509Certificate>,
        authType: String,
        host: String,
    ): List<X509Certificate> {
        ChainResolver.lastAuthType = authType
        ChainResolver.onCheckServerTrusted?.invoke()
        val delay = ChainResolver.chainDelayMs
        if (delay > 0L) {
            try {
                Thread.sleep(delay)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                throw CertificateException("chain validation interrupted")
            }
        }
        tm.checkServerTrusted(chain, authType)
        return ChainResolver.resolve(chain)
    }

    fun isUserAddedCertificate(cert: X509Certificate): Boolean =
        ChainResolver.isUserRoot(cert)
}

object ChainResolver {
    var systemRoot: X509Certificate? = null
    var userRoot: X509Certificate? = null
    var unknownRoot: X509Certificate? = null
    var directUserLeaf: X509Certificate? = null
    var directSysLeaf: X509Certificate? = null
    @Volatile var chainDelayMs: Long = 0L
    @Volatile var lastAuthType: String? = null
    @Volatile var onCheckServerTrusted: (() -> Unit)? = null

    fun isUserRoot(cert: X509Certificate): Boolean =
        userRoot?.encoded?.contentEquals(cert.encoded) == true ||
            directUserLeaf?.encoded?.contentEquals(cert.encoded) == true

    fun resolve(chain: Array<X509Certificate>): List<X509Certificate> {
        val out = chain.toMutableList()
        val last = out.last()
        val anchors = listOfNotNull(systemRoot, userRoot, unknownRoot, directUserLeaf, directSysLeaf)
        for (anchor in anchors) {
            if (last.encoded.contentEquals(anchor.encoded)) return out
            if (last.issuerX500Principal == anchor.subjectX500Principal) {
                try {
                    last.verify(anchor.publicKey)
                    out.add(anchor)
                    return out
                } catch (_: Exception) {
                }
            }
        }
        throw CertificateException("untrusted root")
    }
}
EOF

cat > Main.kt <<'EOF'
import android.net.http.ChainResolver
import android.os.SystemClock
import com.nllewellyn.nts.AndroidCertVerifier
import com.nllewellyn.nts.RevocationCheck
import com.sun.net.httpserver.HttpServer
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.security.Key
import java.security.KeyFactory
import java.security.KeyStoreSpi
import java.security.Provider
import java.security.Security
import java.security.Signature
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.text.SimpleDateFormat
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.system.exitProcess

fun cert(name: String): X509Certificate =
    File("$name.pem").inputStream().use {
        CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
    }

class FakeAndroidCAStore : KeyStoreSpi() {
    private val sysRoot = cert("root")
    private val usrRoot = cert("user_root")
    private val unkRoot = cert("unknown_root")
    private val directUsr = cert("direct_user_leaf")
    private val directSys = cert("direct_sys_leaf")
    private val entries = mapOf(
        "system:root.0" to sysRoot,
        "user:user_root.0" to usrRoot,
        "unclassified:unknown.0" to unkRoot,
        "user:direct_user_leaf.0" to directUsr,
        "system:direct_sys_leaf.0" to directSys,
    )
    override fun engineAliases(): Enumeration<String> = Collections.enumeration(entries.keys)
    override fun engineContainsAlias(alias: String) = alias in entries
    override fun engineSize() = entries.size
    override fun engineIsCertificateEntry(alias: String) = alias in entries
    override fun engineGetCertificate(alias: String): Certificate? = entries[alias]
    override fun engineLoad(stream: InputStream?, password: CharArray?) = Unit
    override fun engineIsKeyEntry(alias: String) = false
    override fun engineGetKey(alias: String, password: CharArray?): Key? = null
    override fun engineGetCertificateChain(alias: String): Array<Certificate>? = null
    override fun engineGetCreationDate(alias: String): Date? = null
    override fun engineGetCertificateAlias(cert: Certificate): String? =
        entries.entries.firstOrNull { it.value.encoded.contentEquals(cert.encoded) }?.key
    override fun engineSetKeyEntry(a: String, k: Key, p: CharArray?, c: Array<Certificate>?) = TODO()
    override fun engineSetKeyEntry(a: String, k: ByteArray, c: Array<Certificate>?) = TODO()
    override fun engineSetCertificateEntry(a: String, c: Certificate) = TODO()
    override fun engineDeleteEntry(a: String) = TODO()
    override fun engineStore(stream: OutputStream?, password: CharArray?) = TODO()
}

class FakeRootsProvider : Provider("FakeRoots", "1", "") {
    init {
        put("KeyStore.AndroidCAStore", FakeAndroidCAStore::class.java.name)
    }
}

fun expect(name: String, want: Any?, got: Any?) {
    if (want != got) {
        System.err.println("FAIL: $name: want <$want>, got <$got>")
        exitProcess(1)
    }
    println("PASS: $name")
}

internal fun checkRev(
    leafName: String,
    issuerName: String = "intermediate",
    ocsp: ByteArray? = null,
    nowMs: Long = System.currentTimeMillis(),
    timeoutMs: Long = 5_000L,
): RevocationCheck.Result {
    val leaf = cert(leafName)
    val issuer = cert(issuerName)
    val start = RevocationCheck.monotonicClockMs()
    val deadlineMs = RevocationCheck.resolveAbsoluteDeadlineMs(
        if (timeoutMs > 0L) start + timeoutMs else RevocationCheck.DEADLINE_UNBOUNDED_MS,
        startClockMs = start,
    )
    return RevocationCheck.checkRevocationWithDeadline(
        leaf,
        issuer,
        ocsp,
        nowMs,
        deadlineMs,
    )
}

fun verifyAndroid(
    vararg chainNames: String,
    ocsp: ByteArray? = null,
    nowMs: Long = System.currentTimeMillis(),
    timeoutMs: Long = 5_000L,
): String =
    AndroidCertVerifier.verifyCertificateChain(
        "nts.example.test",
        ocsp,
        nowMs,
        if (timeoutMs > 0L) RevocationCheck.monotonicClockMs() + timeoutMs else RevocationCheck.DEADLINE_UNBOUNDED_MS,
        chainNames.map { cert(it).encoded }.toTypedArray(),
    )

fun verifyAndroidAtDeadline(
    vararg chainNames: String,
    ocsp: ByteArray? = null,
    nowMs: Long = System.currentTimeMillis(),
    deadlineBoottimeMs: Long,
): String =
    AndroidCertVerifier.verifyCertificateChain(
        "nts.example.test",
        ocsp,
        nowMs,
        deadlineBoottimeMs,
        chainNames.map { cert(it).encoded }.toTypedArray(),
    )

fun countThreads(name: String) = Thread.getAllStackTraces().keys.count { it.name == name }

fun derTlv(tag: Int, value: ByteArray): ByteArray {
    val len = value.size
    val lenBytes = when {
        len < 0x80 -> byteArrayOf(len.toByte())
        len <= 0xFF -> byteArrayOf(0x81.toByte(), len.toByte())
        else -> byteArrayOf(0x82.toByte(), (len ushr 8).toByte(), len.toByte())
    }
    return byteArrayOf(tag.toByte()) + lenBytes + value
}

fun buildCriticalEntryExtCrl(issuer: X509Certificate, pk8Der: ByteArray): ByteArray {
    val fmt = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }
    val now = System.currentTimeMillis()
    val thisUpd = fmt.format(Date(now - 60_000L)).toByteArray(Charsets.US_ASCII)
    val nextUpd = fmt.format(Date(now + 24L * 3_600_000L)).toByteArray(Charsets.US_ASCII)
    val revDate = fmt.format(Date(now - 120_000L)).toByteArray(Charsets.US_ASCII)
    // ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
    val sigAlgId = derTlv(0x30, derTlv(0x06, byteArrayOf(0x2a, 0x86.toByte(), 0x48, 0xce.toByte(), 0x3d, 0x04, 0x03, 0x02)))
    // Unknown critical entry extension OID 1.2.3.4.5.6.8
    val critExt = derTlv(
        0x30,
        derTlv(0x06, byteArrayOf(0x2a, 0x03, 0x04, 0x05, 0x06, 0x08)) +
            derTlv(0x01, byteArrayOf(0xff.toByte())) +
            derTlv(0x04, derTlv(0x0c, "crit".toByteArray(Charsets.UTF_8))),
    )
    // Revoked entry for unrelated serial 0x9999 with critical entry extension.
    val revokedEntry = derTlv(
        0x30,
        derTlv(0x02, byteArrayOf(0x00, 0x99.toByte(), 0x99.toByte())) +
            derTlv(0x17, revDate) +
            derTlv(0x30, critExt),
    )
    val tbs = derTlv(
        0x30,
        derTlv(0x02, byteArrayOf(0x01)) + // v2
            sigAlgId +
            issuer.subjectX500Principal.encoded +
            derTlv(0x17, thisUpd) +
            derTlv(0x17, nextUpd) +
            derTlv(0x30, revokedEntry),
    )
    val priv = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pk8Der))
    val sig = Signature.getInstance("SHA256withECDSA").apply {
        initSign(priv)
        update(tbs)
    }.sign()
    val sigBits = derTlv(0x03, byteArrayOf(0x00) + sig)
    return derTlv(0x30, tbs + sigAlgId + sigBits)
}

fun buildDirNameIdpCrl(issuer: X509Certificate, pk8Der: ByteArray): ByteArray {
    val fmt = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }
    val now = System.currentTimeMillis()
    val thisUpd = fmt.format(Date(now - 60_000L)).toByteArray(Charsets.US_ASCII)
    val nextUpd = fmt.format(Date(now + 24L * 3_600_000L)).toByteArray(Charsets.US_ASCII)
    val sigAlgId = derTlv(0x30, derTlv(0x06, byteArrayOf(0x2a, 0x86.toByte(), 0x48, 0xce.toByte(), 0x3d, 0x04, 0x03, 0x02)))
    // directoryName [4] EXPLICIT Name: CN="corp  ca" encoded as PrintableString (0x13)
    // to differ in ASN.1 tag, casing, and whitespace from leaf's UTF8String "Corp CA".
    val cnAttr = derTlv(
        0x30,
        derTlv(0x06, byteArrayOf(0x55, 0x04, 0x03)) +
            derTlv(0x13, "corp  ca".toByteArray(Charsets.US_ASCII)),
    )
    val x500Name = derTlv(0x30, derTlv(0x31, cnAttr))
    val dirGeneralName = derTlv(0xA4, x500Name)
    val idpValue = derTlv(
        0x30,
        derTlv(0xA0, derTlv(0xA0, dirGeneralName)) +
            derTlv(0x81, byteArrayOf(0xff.toByte())), // onlyContainsUserCerts = TRUE
    )
    // OID 2.5.29.28 (IssuingDistributionPoint), critical = TRUE
    val idpExt = derTlv(
        0x30,
        derTlv(0x06, byteArrayOf(0x55, 0x1d, 0x1c)) +
            derTlv(0x01, byteArrayOf(0xff.toByte())) +
            derTlv(0x04, idpValue),
    )
    val tbs = derTlv(
        0x30,
        derTlv(0x02, byteArrayOf(0x01)) + // v2
            sigAlgId +
            issuer.subjectX500Principal.encoded +
            derTlv(0x17, thisUpd) +
            derTlv(0x17, nextUpd) +
            derTlv(0xA0, derTlv(0x30, idpExt)),
    )
    val priv = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pk8Der))
    val sig = Signature.getInstance("SHA256withECDSA").apply {
        initSign(priv)
        update(tbs)
    }.sign()
    val sigBits = derTlv(0x03, byteArrayOf(0x00) + sig)
    return derTlv(0x30, tbs + sigAlgId + sigBits)
}

fun buildCustomDatesCrl(
    issuer: X509Certificate,
    pk8Der: ByteArray,
    thisUpdateOffsetMs: Long,
    nextUpdateOffsetMs: Long,
): ByteArray {
    val fmt = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }
    val now = System.currentTimeMillis()
    val thisUpd = fmt.format(Date(now + thisUpdateOffsetMs)).toByteArray(Charsets.US_ASCII)
    val nextUpd = fmt.format(Date(now + nextUpdateOffsetMs)).toByteArray(Charsets.US_ASCII)
    val sigAlgId = derTlv(0x30, derTlv(0x06, byteArrayOf(0x2a, 0x86.toByte(), 0x48, 0xce.toByte(), 0x3d, 0x04, 0x03, 0x02)))
    val tbs = derTlv(
        0x30,
        derTlv(0x02, byteArrayOf(0x01)) + // v2
            sigAlgId +
            issuer.subjectX500Principal.encoded +
            derTlv(0x17, thisUpd) +
            derTlv(0x17, nextUpd),
    )
    val priv = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pk8Der))
    val sig = Signature.getInstance("SHA256withECDSA").apply {
        initSign(priv)
        update(tbs)
    }.sign()
    val sigBits = derTlv(0x03, byteArrayOf(0x00) + sig)
    return derTlv(0x30, tbs + sigAlgId + sigBits)
}

fun buildNonCriticalDeltaCrl(issuer: X509Certificate, pk8Der: ByteArray): ByteArray {
    val fmt = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }
    val now = System.currentTimeMillis()
    val thisUpd = fmt.format(Date(now - 60_000L)).toByteArray(Charsets.US_ASCII)
    val nextUpd = fmt.format(Date(now + 24L * 3_600_000L)).toByteArray(Charsets.US_ASCII)
    val sigAlgId = derTlv(0x30, derTlv(0x06, byteArrayOf(0x2a, 0x86.toByte(), 0x48, 0xce.toByte(), 0x3d, 0x04, 0x03, 0x02)))
    // OID 2.5.29.27 (deltaCRLIndicator), critical omitted (non-critical), baseCRLNumber = 1.
    val deltaExt = derTlv(
        0x30,
        derTlv(0x06, byteArrayOf(0x55, 0x1d, 0x1b)) +
            derTlv(0x04, derTlv(0x02, byteArrayOf(0x01))),
    )
    val tbs = derTlv(
        0x30,
        derTlv(0x02, byteArrayOf(0x01)) + // v2
            sigAlgId +
            issuer.subjectX500Principal.encoded +
            derTlv(0x17, thisUpd) +
            derTlv(0x17, nextUpd) +
            derTlv(0xA0, derTlv(0x30, deltaExt)),
    )
    val priv = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pk8Der))
    val sig = Signature.getInstance("SHA256withECDSA").apply {
        initSign(priv)
        update(tbs)
    }.sign()
    val sigBits = derTlv(0x03, byteArrayOf(0x00) + sig)
    return derTlv(0x30, tbs + sigAlgId + sigBits)
}

fun main() {
    Thread.setDefaultUncaughtExceptionHandler { _, e ->
        System.err.println("FAIL: ${e.stackTraceToString()}")
        exitProcess(1)
    }
    ChainResolver.systemRoot = cert("root")
    ChainResolver.userRoot = cert("user_root")
    ChainResolver.unknownRoot = cert("unknown_root")
    ChainResolver.directUserLeaf = cert("direct_user_leaf")
    ChainResolver.directSysLeaf = cert("direct_sys_leaf")
    Security.addProvider(FakeRootsProvider())

    // Trigger AndroidCertVerifier init (wires SystemClock.elapsedRealtime) and
    // verify bootstrap readiness.
    expect("AndroidCertVerifier.isAvailable()", true, AndroidCertVerifier.isAvailable())

    val critEntryCrlDer = buildCriticalEntryExtCrl(cert("intermediate"), File("intermediate.pk8").readBytes())
    val dirNameIdpCrlDer = buildDirNameIdpCrl(cert("intermediate"), File("intermediate.pk8").readBytes())
    val reversedDatesCrlDer = buildCustomDatesCrl(
        cert("intermediate"),
        File("intermediate.pk8").readBytes(),
        thisUpdateOffsetMs = 10L * 60_000L,
        nextUpdateOffsetMs = 5L * 60_000L,
    )
    val equalDatesCrlDer = buildCustomDatesCrl(
        cert("intermediate"),
        File("intermediate.pk8").readBytes(),
        thisUpdateOffsetMs = 5L * 60_000L,
        nextUpdateOffsetMs = 5L * 60_000L,
    )
    val nonCritDeltaCrlDer = buildNonCriticalDeltaCrl(
        cert("intermediate"),
        File("intermediate.pk8").readBytes(),
    )

    val hits = ConcurrentHashMap<String, AtomicInteger>()
    val stalled = AtomicInteger()
    val ocspPostCount = AtomicInteger()
    val releaseStalls = CountDownLatch(1)
    val releaseOcspStalls = CountDownLatch(1)
    val mixedAttempt = AtomicInteger()

    val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    server.executor = Executors.newCachedThreadPool { Thread(it).apply { isDaemon = true } }
    server.createContext("/") { exchange ->
        val path = exchange.requestURI.path.removePrefix("/")
        hits.computeIfAbsent(path) { AtomicInteger() }.incrementAndGet()
        when {
            path.startsWith("stall") -> {
                stalled.incrementAndGet()
                releaseStalls.await()
                exchange.sendResponseHeaders(404, -1)
            }
            path == "ocsp-stall" || path.startsWith("ocsp-stall/") -> {
                releaseOcspStalls.await()
                exchange.sendResponseHeaders(404, -1)
            }
            path == "trickle" -> {
                exchange.sendResponseHeaders(200, 0)
                try {
                    exchange.responseBody.use { out ->
                        val chunk = ByteArray(64)
                        repeat(30) {
                            out.write(chunk)
                            out.flush()
                            Thread.sleep(60)
                        }
                    }
                } catch (_: Exception) {
                }
            }
            path == "slow-drip" -> {
                // Sends 1 byte every 200 ms (just below a 300 ms caller timeout)
                // to verify the caller aborts at the shared deadline rather than
                // extending per-read timeouts past it.
                exchange.sendResponseHeaders(200, 0)
                try {
                    exchange.responseBody.use { out ->
                        val one = byteArrayOf(0x30)
                        repeat(8) {
                            out.write(one)
                            out.flush()
                            Thread.sleep(200)
                        }
                    }
                } catch (_: Exception) {
                }
            }
            path == "expire-mid-fetch" -> {
                Thread.sleep(250)
                val body = File("intermediate.crl").readBytes()
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            path == "sleep-wait" -> {
                Thread.sleep(450)
                val body = File("intermediate.crl").readBytes()
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            path == "slow-sf" -> {
                Thread.sleep(200)
                val body = File("intermediate.crl").readBytes()
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            path == "mixed-sf" -> {
                val n = mixedAttempt.incrementAndGet()
                Thread.sleep(if (n == 1) 450 else 50)
                val body = File("intermediate.crl").readBytes()
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            path == "mixed-sf2" -> {
                // Every request takes 300 ms: short callers (120 ms) always
                // time out, while a long caller (3 s) retrying must NOT get
                // stuck behind a second short caller's flight.
                Thread.sleep(300)
                val body = File("intermediate.crl").readBytes()
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            path == "redirect-ok" -> {
                exchange.responseHeaders.add("Location", "/clean")
                exchange.sendResponseHeaders(302, -1)
            }
            path == "redirect-loop" -> {
                exchange.responseHeaders.add("Location", "/redirect-loop")
                exchange.sendResponseHeaders(302, -1)
            }
            path == "redirect-file" -> {
                exchange.responseHeaders.add("Location", "file:///etc/hosts")
                exchange.sendResponseHeaders(302, -1)
            }
            path == "fail-503" || path == "dp-mirror-a-503" ||
                path == "dp-overlap-a-503" || path == "dp-overlap-c-503" -> {
                exchange.sendResponseHeaders(503, -1)
            }
            path == "late-503" -> {
                // Advance the suspend-inclusive clock past the caller's budget
                // right before returning HTTP 503 so conn.responseCode returns
                // 503 normally (no SocketTimeoutException) and the post-response
                // deadline check must classify it as TIMED_OUT, not UNAVAILABLE.
                SystemClock.offsetMs += 5_000L
                exchange.sendResponseHeaders(503, -1)
            }
            path == "entry-crit" -> {
                exchange.sendResponseHeaders(200, critEntryCrlDer.size.toLong())
                exchange.responseBody.use { it.write(critEntryCrlDer) }
            }
            path == "dir-equiv" -> {
                exchange.sendResponseHeaders(200, dirNameIdpCrlDer.size.toLong())
                exchange.responseBody.use { it.write(dirNameIdpCrlDer) }
            }
            path == "reversed-dates" -> {
                exchange.sendResponseHeaders(200, reversedDatesCrlDer.size.toLong())
                exchange.responseBody.use { it.write(reversedDatesCrlDer) }
            }
            path == "equal-dates" -> {
                exchange.sendResponseHeaders(200, equalDatesCrlDer.size.toLong())
                exchange.responseBody.use { it.write(equalDatesCrlDer) }
            }
            path == "noncrit-delta" -> {
                exchange.sendResponseHeaders(200, nonCritDeltaCrlDer.size.toLong())
                exchange.responseBody.use { it.write(nonCritDeltaCrlDer) }
            }
            path == "oversized-hdr" -> {
                val bigLen = (RevocationCheck.MAX_CRL_BYTES + 1).toLong()
                exchange.sendResponseHeaders(200, bigLen)
            }
            path == "oversized-chunked" -> {
                exchange.sendResponseHeaders(200, 0)
                try {
                    exchange.responseBody.use { out ->
                        val chunk = ByteArray(64 * 1024)
                        var sent = 0
                        while (sent <= RevocationCheck.MAX_CRL_BYTES + 65536) {
                            out.write(chunk)
                            sent += chunk.size
                        }
                    }
                } catch (_: Exception) {
                }
            }
            path == "bad-sig" -> {
                // Mutate the DER CRL signature bytes (not PEM footer whitespace)
                // so parsing succeeds and signature verification must reject it.
                val body = File("intermediate.crl.der").readBytes()
                body[body.size - 1] = (body[body.size - 1].toInt() xor 0x01).toByte()
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            path in setOf(
                "ocsp-equiv-good",
                "ocsp-equiv-revoked",
            ) -> {
                if (exchange.requestMethod.equals("POST", ignoreCase = true) &&
                    exchange.requestHeaders.getFirst("Content-Type")
                        ?.startsWith("application/ocsp-request") == true
                ) {
                    ocspPostCount.incrementAndGet()
                }
                val reqBytes = exchange.requestBody.readBytes()
                val tmpReq = File.createTempFile("ocsp-equiv-req-", ".der")
                val tmpResp = File.createTempFile("ocsp-equiv-resp-", ".der")
                try {
                    tmpReq.writeBytes(reqBytes)
                    // `-CA equiv_inter_utf8.pem` only matches requests whose
                    // CertID.issuerNameHash hashes leaf.issuer DER (UTF8String);
                    // signing good with equiv_inter (CA) and revoked with
                    // equiv_ocsp_signer (delegated) covers both signer paths.
                    val rsigner = if (path == "ocsp-equiv-good") "equiv_inter" else "equiv_ocsp_signer"
                    val proc = ProcessBuilder(
                        "openssl", "ocsp",
                        "-index", "equiv_index.txt",
                        "-rsigner", "$rsigner.pem",
                        "-rkey", "$rsigner.key",
                        "-CA", "equiv_inter_utf8.pem",
                        "-reqin", tmpReq.absolutePath,
                        "-nmin", "60",
                        "-respout", tmpResp.absolutePath,
                    ).redirectErrorStream(true).start()
                    proc.waitFor()
                    val body = tmpResp.readBytes()
                    exchange.responseHeaders.add("Content-Type", "application/ocsp-response")
                    exchange.sendResponseHeaders(200, body.size.toLong())
                    exchange.responseBody.use { it.write(body) }
                } finally {
                    tmpReq.delete()
                    tmpResp.delete()
                }
            }
            path == "ca-leaf-ocsp-corrupt" -> {
                val body = byteArrayOf(1, 2, 3, 4)
                exchange.responseHeaders.add("Content-Type", "application/ocsp-response")
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            path in setOf(
                "ocsp-good",
                "ocsp-revoked",
                "ca-leaf-ocsp-good",
                "ca-leaf-ocsp-revoked",
                "both-crl-fail-ocsp-good",
                "both-crl-fail-ocsp-revoked",
            ) -> {
                if (exchange.requestMethod.equals("POST", ignoreCase = true) &&
                    exchange.requestHeaders.getFirst("Content-Type")
                        ?.startsWith("application/ocsp-request") == true
                ) {
                    ocspPostCount.incrementAndGet()
                }
                val reqBytes = exchange.requestBody.readBytes()
                val tmpReq = File.createTempFile("ocsp-req-", ".der")
                val tmpResp = File.createTempFile("ocsp-resp-", ".der")
                try {
                    tmpReq.writeBytes(reqBytes)
                    val proc = ProcessBuilder(
                        "openssl", "ocsp",
                        "-index", "index.txt",
                        "-rsigner", "intermediate.pem",
                        "-rkey", "intermediate.key",
                        "-CA", "intermediate.pem",
                        "-reqin", tmpReq.absolutePath,
                        "-nmin", "60",
                        "-respout", tmpResp.absolutePath,
                    ).redirectErrorStream(true).start()
                    proc.waitFor()
                    val body = tmpResp.readBytes()
                    exchange.responseHeaders.add("Content-Type", "application/ocsp-response")
                    exchange.sendResponseHeaders(200, body.size.toLong())
                    exchange.responseBody.use { it.write(body) }
                } finally {
                    tmpReq.delete()
                    tmpResp.delete()
                }
            }
            else -> {
                val file = when (path) {
                    "clean", "revoked" -> "intermediate.crl"
                    "idp-clean", "idp-revoked" -> "idp_match.crl"
                    "idp-wrong" -> "idp_wrong.crl"
                    "idp-ca-only" -> "idp_ca_only.crl"
                    "dp-mirror-b" -> "idp_mirror.crl"
                    "dp-overlap-b" -> "idp_overlap_c.crl"
                    "mixed-ldap" -> "idp_ldap.crl"
                    "userinfo-http" -> "idp_http_userinfo.crl"
                    "userinfo-ftp" -> "idp_ftp_userinfo.crl"
                    "mixed-rfc822" -> "idp_rfc822.crl"
                    "unknown-crit" -> "unknown_crit.crl"
                    "no-crlsign-leaf" -> "no_crlsign_ca.crl"
                    "unknown-revoked" -> "unknown_inter.crl"
                    "pss-sha1" -> "pss_sha1.crl"
                    "pss-mgf1-sha1" -> "pss_mgf1_sha1.crl"
                    "pss-sha256" -> "pss_sha256.crl"
                    else -> null
                }
                if (file == null) {
                    exchange.sendResponseHeaders(404, -1)
                } else {
                    val body = File(file).readBytes()
                    exchange.sendResponseHeaders(200, body.size.toLong())
                    exchange.responseBody.use { it.write(body) }
                }
            }
        }
        exchange.close()
    }
    server.start()
    System.setProperty("http.proxyHost", "127.0.0.1")
    System.setProperty("http.proxyPort", server.address.port.toString())

    val now = System.currentTimeMillis()

    // 1. Basic CRL clean, cache hit, revoked, missing, backup failover.
    expect("clean CRL", RevocationCheck.RESULT_OK, checkRev("clean").code)
    expect("clean CRL fetched once", 1, hits["clean"]?.get())
    expect("clean CRL served from cache", RevocationCheck.RESULT_OK, checkRev("clean").code)
    expect("clean CRL cache hit sent no HTTP", 1, hits["clean"]?.get())
    expect("revoked CRL", RevocationCheck.RESULT_REVOKED, checkRev("revoked").code)
    expect("missing CRL (404)", RevocationCheck.RESULT_UNAVAILABLE, checkRev("missing").code)

    // Clear cache before failover so `fail-503` MUST be requested before `clean`.
    RevocationCheck.clearCacheForTesting()
    val cleanBeforeFailover = hits["clean"]?.get() ?: 0
    val fail503Before = hits["fail-503"]?.get() ?: 0
    expect("failover to second CRL DP after 503", RevocationCheck.RESULT_OK, checkRev("failover").code)
    expect("failover actually requested fail-503", fail503Before + 1, hits["fail-503"]?.get())
    expect("failover actually fetched backup clean CRL", cleanBeforeFailover + 1, hits["clean"]?.get())

    // 2. Redirects & size caps.
    expect("valid 302 redirect", RevocationCheck.RESULT_OK, checkRev("redirect-ok").code)
    expect("redirect loop rejected", RevocationCheck.RESULT_UNAVAILABLE, checkRev("redirect-loop").code)
    expect("file:// redirect rejected", RevocationCheck.RESULT_UNAVAILABLE, checkRev("redirect-file").code)
    expect("oversized Content-Length rejected", RevocationCheck.RESULT_UNAVAILABLE, checkRev("oversized-hdr").code)
    expect("oversized chunked body rejected", RevocationCheck.RESULT_UNAVAILABLE, checkRev("oversized-chunked").code)

    // 3. RFC 5280 validation: bad DER sig, RSASSA-PSS weak/strong, wrong issuer, missing cRLSign, expired, clock skew, IDP, critical ext.
    val badSigRes = checkRev("bad-sig")
    expect("tampered DER CRL signature rejected", RevocationCheck.RESULT_UNAVAILABLE, badSigRes.code)
    expect("tampered DER CRL failed signature check (not parse)", true, badSigRes.message?.contains("signature verification failed") == true)
    expect("tampered CRL is not cached", RevocationCheck.RESULT_UNAVAILABLE, checkRev("bad-sig").code)
    expect("tampered CRL refetched instead of cached", 2, hits["bad-sig"]?.get())

    val pssSha1Res = checkRev("pss-sha1", issuerName = "rsa_inter")
    expect("RSASSA-PSS SHA-1 CRL rejected", RevocationCheck.RESULT_UNAVAILABLE, pssSha1Res.code)
    expect("RSASSA-PSS SHA-1 reason mentions weak algorithm", true, pssSha1Res.message?.contains("weak signature algorithm") == true)
    val pssMgf1Res = checkRev("pss-mgf1-sha1", issuerName = "rsa_inter")
    expect("RSASSA-PSS MGF1-SHA-1 CRL rejected", RevocationCheck.RESULT_UNAVAILABLE, pssMgf1Res.code)
    expect("RSASSA-PSS empty default params rejected", false, RevocationCheck.isStrongRsassaPssParams(byteArrayOf(0x30, 0x00)))
    expect("RSASSA-PSS SHA-256 CRL accepted", RevocationCheck.RESULT_OK, checkRev("pss-sha256", issuerName = "rsa_inter").code)

    expect("issuer mismatch rejected", RevocationCheck.RESULT_UNAVAILABLE, checkRev("clean", issuerName = "other_ca").code)
    expect("issuer without cRLSign rejected", RevocationCheck.RESULT_UNAVAILABLE, checkRev("no-crlsign-leaf", issuerName = "no_crlsign_ca").code)
    expect("expired CRL rejected (nowMs past nextUpdate)", RevocationCheck.RESULT_UNAVAILABLE, checkRev("clean", nowMs = now + 10L * 86_400_000L).code)
    expect("thisUpdate within 15m skew accepted", RevocationCheck.RESULT_OK, checkRev("clean", nowMs = now - 5L * 60_000L).code)
    expect("thisUpdate >15m in future rejected", RevocationCheck.RESULT_UNAVAILABLE, checkRev("clean", nowMs = now - 30L * 60_000L).code)
    val reversedRes = checkRev("reversed-dates")
    expect("reversed CRL dates (nextUpdate < thisUpdate) rejected", RevocationCheck.RESULT_UNAVAILABLE, reversedRes.code)
    expect("reversed CRL dates reason mentions ordering", true, reversedRes.message?.contains("nextUpdate must be after thisUpdate") == true)
    expect("reversed CRL dates not cached", RevocationCheck.RESULT_UNAVAILABLE, checkRev("reversed-dates").code)
    expect("reversed CRL dates refetched", 2, hits["reversed-dates"]?.get())
    val equalRes = checkRev("equal-dates")
    expect("equal CRL dates (nextUpdate == thisUpdate) rejected", RevocationCheck.RESULT_UNAVAILABLE, equalRes.code)
    expect("equal CRL dates reason mentions ordering", true, equalRes.message?.contains("nextUpdate must be after thisUpdate") == true)
    expect("equal CRL dates not cached", RevocationCheck.RESULT_UNAVAILABLE, checkRev("equal-dates").code)
    expect("equal CRL dates refetched", 2, hits["equal-dates"]?.get())
    expect("critical IDP matching leaf DP (clean)", RevocationCheck.RESULT_OK, checkRev("idp-clean").code)
    expect("critical IDP matching leaf DP (revoked)", RevocationCheck.RESULT_REVOKED, checkRev("idp-revoked").code)
    expect("critical IDP wrong shard blocked (partition substitution)", RevocationCheck.RESULT_UNAVAILABLE, checkRev("idp-wrong").code)
    expect("critical IDP onlyContainsCACerts rejects end-entity leaf", RevocationCheck.RESULT_UNAVAILABLE, checkRev("idp-ca-only").code)
    expect("critical IDP onlyContainsCACerts accepts clean CA leaf", RevocationCheck.RESULT_OK, checkRev("ca-leaf-ca-crl-clean").code)
    expect("critical IDP onlyContainsCACerts reports revoked CA leaf", RevocationCheck.RESULT_REVOKED, checkRev("ca-leaf-ca-crl-revoked").code)
    expect("cached onlyContainsCACerts CRL still rejects end-entity leaf", RevocationCheck.RESULT_UNAVAILABLE, checkRev("idp-ca-only").code)
    expect("critical IDP onlyContainsUserCerts rejects CA leaf", RevocationCheck.RESULT_UNAVAILABLE, checkRev("ca-leaf-user-crl").code)

    // Per-DP fullName intersection: same DP [A(503), B] matches IDP=[A],
    // while distinct DPs DP1=[A(503)] + DP2=[B] must NOT match across shards.
    RevocationCheck.clearCacheForTesting()
    val mirrorABefore = hits["dp-mirror-a-503"]?.get() ?: 0
    val mirrorBBefore = hits["dp-mirror-b"]?.get() ?: 0
    expect("same-DP mirror failover matches IDP naming failed mirror A", RevocationCheck.RESULT_OK, checkRev("dp-mirror-failover").code)
    expect("same-DP mirror failover tried mirror A first", mirrorABefore + 1, hits["dp-mirror-a-503"]?.get())
    expect("same-DP mirror failover fetched mirror B", mirrorBBefore + 1, hits["dp-mirror-b"]?.get())
    expect("distinct-DP shard does not match another DP's IDP name", RevocationCheck.RESULT_UNAVAILABLE, checkRev("dp-two-shards").code)

    // Overlapping DPs sharing mirror B: DP1=[A(503), B], DP2=[B, C(503)],
    // where B's CRL IDP names C -> must match under DP2 without fetching B twice.
    RevocationCheck.clearCacheForTesting()
    val ovBBefore = hits["dp-overlap-b"]?.get() ?: 0
    expect("overlapping DPs retain shared mirror in DP2 scope", RevocationCheck.RESULT_OK, checkRev("dp-overlap").code)
    expect("overlapping DPs fetched shared mirror B exactly once", ovBBefore + 1, hits["dp-overlap-b"]?.get())
    expect("overlapping DPs second check hits cached mirror B", RevocationCheck.RESULT_OK, checkRev("dp-overlap").code)
    expect("overlapping DPs cache hit sent no extra HTTP for B", ovBBefore + 1, hits["dp-overlap-b"]?.get())

    // Scheme/host casing and default-port variants share one canonical URL
    // identity, so 5 variants of fail-503 send only 1 HTTP request and do not
    // exhaust MAX_URLS before reaching clean.
    RevocationCheck.clearCacheForTesting()
    val uvFailBefore = hits["fail-503"]?.get() ?: 0
    expect("URL casing/port variants collapse to one canonical fetch", RevocationCheck.RESULT_OK, checkRev("url-variants").code)
    expect("URL casing/port variants hit fail-503 only once", uvFailBefore + 1, hits["fail-503"]?.get())

    // Mixed-scheme HTTP+LDAP DP matches CRL whose IDP names only the LDAP URI
    // (preserving non-HTTP scope names without attempting to fetch LDAP).
    expect("mixed HTTP+LDAP DP matches LDAP IDP (clean)", RevocationCheck.RESULT_OK, checkRev("mixed-ldap-clean").code)
    expect("mixed HTTP+LDAP DP matches LDAP IDP (revoked)", RevocationCheck.RESULT_REVOKED, checkRev("mixed-ldap-revoked").code)

    // Equivalent directoryName encoding (UTF8String "Corp CA" in leaf DP vs
    // PrintableString "corp  ca" in CRL IDP) matches via X500Principal.CANONICAL.
    expect("equivalent directoryName encodings match IDP scope", RevocationCheck.RESULT_OK, checkRev("dir-equiv").code)

    // URI userinfo and fragment preservation: different userinfo partitions
    // must NOT collide in HTTP or mixed HTTP/FTP IDP scope matching.
    expect("HTTP userinfo mismatch rejected (partition-a != partition-b)", RevocationCheck.RESULT_UNAVAILABLE, checkRev("userinfo-http-mismatch").code)
    expect("HTTP userinfo match accepted (partition-b with host case/port)", RevocationCheck.RESULT_OK, checkRev("userinfo-http-match").code)
    expect("mixed HTTP/FTP userinfo mismatch rejected (partition-a != partition-b)", RevocationCheck.RESULT_UNAVAILABLE, checkRev("userinfo-ftp-mismatch").code)
    expect("mixed HTTP/FTP userinfo match accepted (partition-b with host case/port)", RevocationCheck.RESULT_OK, checkRev("userinfo-ftp-match").code)
    expect("normalizeUri preserves distinct fragments", false, RevocationCheck.normalizeUri("http://crl.test/list#part-a") == RevocationCheck.normalizeUri("http://crl.test/list#part-b"))
    expect("normalizeUri preserves userinfo", "http://partition-a@crl.test/list", RevocationCheck.normalizeUri("http://partition-a@CRL.TEST:80/list"))
    expect("normalizeScopeUri preserves FTP userinfo", "ftp://partition-a@crl.test/list", RevocationCheck.normalizeScopeUri("ftp://partition-a@CRL.TEST:21/list"))

    // Mixed HTTP + rfc822Name DP matches domain case-insensitively (RFC 5280 §7.5)
    // while keeping local-part case-sensitive.
    expect("mixed HTTP/rfc822Name domain-case match (clean)", RevocationCheck.RESULT_OK, checkRev("mixed-rfc822-clean").code)
    expect("mixed HTTP/rfc822Name domain-case match (revoked)", RevocationCheck.RESULT_REVOKED, checkRev("mixed-rfc822-revoked").code)
    expect("mixed HTTP/rfc822Name local-part case mismatch rejected", RevocationCheck.RESULT_UNAVAILABLE, checkRev("mixed-rfc822-local-mismatch").code)

    expect("unknown critical CRL extension rejected", RevocationCheck.RESULT_UNAVAILABLE, checkRev("unknown-crit").code)
    val nonCritDeltaRes = checkRev("noncrit-delta")
    expect("non-critical delta CRL rejected", RevocationCheck.RESULT_UNAVAILABLE, nonCritDeltaRes.code)
    expect("non-critical delta CRL reason mentions delta CRL", true, nonCritDeltaRes.message?.contains("delta CRLs are not supported") == true)
    expect("non-critical delta CRL not cached", RevocationCheck.RESULT_UNAVAILABLE, checkRev("noncrit-delta").code)
    expect("non-critical delta CRL refetched", 2, hits["noncrit-delta"]?.get())
    val entryCritRes = checkRev("entry-crit")
    expect("unknown critical CRL entry extension rejects unrevoked leaf", RevocationCheck.RESULT_UNAVAILABLE, entryCritRes.code)
    expect("unknown critical entry ext reason mentions entry extension", true, entryCritRes.message?.contains("critical entry extension") == true)
    expect("reason-restricted leaf DP skipped", RevocationCheck.RESULT_UNAVAILABLE, checkRev("reasons-dp").code)
    expect("cert with no CRL and no OCSP", RevocationCheck.RESULT_UNAVAILABLE, checkRev("no-rev-info").code)

    // 4. Singleflight coalescing (4 concurrent callers -> 1 HTTP fetch).
    val sfResults = Collections.synchronizedList(mutableListOf<Int>())
    val sfThreads = (0 until 4).map { thread { sfResults += checkRev("slow-sf").code } }
    sfThreads.forEach { it.join() }
    expect("singleflight all 4 callers succeed", List(4) { RevocationCheck.RESULT_OK }, sfResults.toList())
    expect("singleflight sent exactly 1 HTTP request", 1, hits["slow-sf"]?.get())

    // 5. Mixed-deadline singleflight: short caller times out, long caller succeeds.
    var shortResult = -1
    var longResult = -1
    val tShort = thread { shortResult = checkRev("mixed-sf", timeoutMs = 150L).code }
    Thread.sleep(30)
    val tLong = thread { longResult = checkRev("mixed-sf", timeoutMs = 3_000L).code }
    tShort.join()
    tLong.join()
    expect("mixed-deadline short caller times out", RevocationCheck.RESULT_TIMED_OUT, shortResult)
    expect("mixed-deadline long caller still succeeds", RevocationCheck.RESULT_OK, longResult)

    // Successive shorter-budget shared flights: two consecutive 120 ms callers
    // must not force a concurrent 3 s caller to time out prematurely.
    var short1Res = -1
    var short2Res = -1
    var long2Res = -1
    val tS1 = thread { short1Res = checkRev("mixed-sf2", timeoutMs = 120L).code }
    Thread.sleep(25)
    val tL2 = thread { long2Res = checkRev("mixed-sf2", timeoutMs = 3_000L).code }
    Thread.sleep(105)
    val tS2 = thread { short2Res = checkRev("mixed-sf2", timeoutMs = 120L).code }
    tS1.join()
    tS2.join()
    tL2.join()
    expect("successive short flight 1 times out", RevocationCheck.RESULT_TIMED_OUT, short1Res)
    expect("successive short flight 2 times out", RevocationCheck.RESULT_TIMED_OUT, short2Res)
    expect("long caller succeeds despite successive short flights", RevocationCheck.RESULT_OK, long2Res)

    // 6. Trickle-feed & slow-drip bounded by total deadline.
    val trickleStart = System.nanoTime()
    val trickleRes = checkRev("trickle", timeoutMs = 350L)
    val trickleMs = (System.nanoTime() - trickleStart) / 1_000_000L
    expect("trickle-feed times out", RevocationCheck.RESULT_TIMED_OUT, trickleRes.code)
    expect("trickle-feed bounded by deadline ($trickleMs ms)", true, trickleMs in 250..1_200)

    val dripStart = System.nanoTime()
    val dripRes = checkRev("slow-drip", timeoutMs = 300L)
    val dripMs = (System.nanoTime() - dripStart) / 1_000_000L
    expect("slow-drip (200ms chunks on 300ms budget) times out", RevocationCheck.RESULT_TIMED_OUT, dripRes.code)
    expect("slow-drip bounded by shared deadline ($dripMs ms)", true, dripMs in 240..650)

    // HTTP 503 arriving after the deadline must classify as TIMED_OUT (never
    // UNAVAILABLE, which would trigger bundled-root fallback under platformWithFallback).
    val late503Res = checkRev("late-503", timeoutMs = 1_000L)
    expect("late HTTP 503 after deadline returns timed out (not unavailable)", RevocationCheck.RESULT_TIMED_OUT, late503Res.code)

    // Mid-fetch CRL expiry: start 100 ms before intermediate.crl's nextUpdate,
    // fetch takes 250 ms -> post-fetch check MUST reject as expired and NOT cache.
    val interCrl = File("intermediate.crl").inputStream().use {
        CertificateFactory.getInstance("X.509").generateCRL(it) as java.security.cert.X509CRL
    }
    val justBeforeExpiry = interCrl.nextUpdate.time - 100L
    val midFetchRes = checkRev("expire-mid-fetch", nowMs = justBeforeExpiry, timeoutMs = 3_000L)
    expect("CRL expiring mid-fetch rejected after download", RevocationCheck.RESULT_UNAVAILABLE, midFetchRes.code)
    expect("CRL expiring mid-fetch reason mentions nextUpdate", true, midFetchRes.message?.contains("nextUpdate") == true)
    expect("CRL expiring mid-fetch is not cached", 1, hits["expire-mid-fetch"]?.get())
    expect("subsequent call refetches instead of using expired cache", RevocationCheck.RESULT_OK, checkRev("expire-mid-fetch", nowMs = now).code)
    expect("subsequent call hit HTTP", 2, hits["expire-mid-fetch"]?.get())

    // Expiry during CRL validation (with ample call budget remaining) on BOTH
    // cached and freshly fetched paths must reject as unavailable (not clean)
    // and never leave an expired entry cached.
    RevocationCheck.clearCacheForTesting()
    expect("prime clean CRL before validation-expiry test", RevocationCheck.RESULT_OK, checkRev("clean", nowMs = now).code)
    val cleanHitsBeforeCachedExpiry = hits["clean"]?.get() ?: 0
    try {
        RevocationCheck.crlValidateHookForTesting = { SystemClock.offsetMs += 250L }
        val cachedExpRes = checkRev("clean", nowMs = interCrl.nextUpdate.time - 100L, timeoutMs = 5_000L)
        expect("cached CRL expiring during validation rejected (not OK)", RevocationCheck.RESULT_UNAVAILABLE, cachedExpRes.code)
        expect("cached CRL validation-expiry reason mentions nextUpdate", true, cachedExpRes.message?.contains("nextUpdate") == true)
        expect("cached CRL validation-expiry evicted cache and retried fetch", cleanHitsBeforeCachedExpiry + 1, hits["clean"]?.get())

        RevocationCheck.clearCacheForTesting()
        val cleanHitsBeforeFetchExpiry = hits["clean"]?.get() ?: 0
        val fetchedExpRes = checkRev("clean", nowMs = interCrl.nextUpdate.time - 100L, timeoutMs = 5_000L)
        expect("fetched CRL expiring during validation rejected (not OK)", RevocationCheck.RESULT_UNAVAILABLE, fetchedExpRes.code)
        expect("fetched CRL validation-expiry reason mentions nextUpdate", true, fetchedExpRes.message?.contains("nextUpdate") == true)
        expect("fetched CRL validation-expiry fetched once", cleanHitsBeforeFetchExpiry + 1, hits["clean"]?.get())
    } finally {
        RevocationCheck.crlValidateHookForTesting = null
    }
    val cleanHitsAfterFetchExpiry = hits["clean"]?.get() ?: 0
    expect("fetched CRL expiring during validation was not cached", RevocationCheck.RESULT_OK, checkRev("clean", nowMs = now).code)
    expect("recovery after validation-expiry refetched from HTTP", cleanHitsAfterFetchExpiry + 1, hits["clean"]?.get())

    // Exclusive nextUpdate boundary: at exact nowMs == nextUpdate.time, both
    // cached and freshly fetched CRLs must be rejected (and never cached),
    // while just before nextUpdate remains valid.
    expect("CRL valid just before nextUpdate", RevocationCheck.RESULT_OK, checkRev("clean", nowMs = interCrl.nextUpdate.time - 1_000L).code)
    val cleanHitsBeforeExactCached = hits["clean"]?.get() ?: 0
    val exactCachedRes = checkRev("clean", nowMs = interCrl.nextUpdate.time)
    expect("cached CRL rejected at exact nextUpdate boundary", RevocationCheck.RESULT_UNAVAILABLE, exactCachedRes.code)
    expect("cached CRL exact nextUpdate reason mentions nextUpdate", true, exactCachedRes.message?.contains("nextUpdate") == true)
    expect("cached CRL exact nextUpdate evicted cache and retried fetch", cleanHitsBeforeExactCached + 1, hits["clean"]?.get())

    RevocationCheck.clearCacheForTesting()
    val cleanHitsBeforeExactFetch = hits["clean"]?.get() ?: 0
    val exactFetchRes = checkRev("clean", nowMs = interCrl.nextUpdate.time)
    expect("freshly fetched CRL rejected at exact nextUpdate boundary", RevocationCheck.RESULT_UNAVAILABLE, exactFetchRes.code)
    expect("freshly fetched CRL exact nextUpdate reason mentions nextUpdate", true, exactFetchRes.message?.contains("nextUpdate") == true)
    expect("freshly fetched CRL exact nextUpdate fetched once", cleanHitsBeforeExactFetch + 1, hits["clean"]?.get())
    val cleanHitsAfterExactFetch = hits["clean"]?.get() ?: 0
    expect("CRL rejected at exact nextUpdate was not cached", RevocationCheck.RESULT_OK, checkRev("clean", nowMs = now).code)
    expect("recovery after exact nextUpdate refetched from HTTP", cleanHitsAfterExactFetch + 1, hits["clean"]?.get())

    try {
        RevocationCheck.crlValidateHookForTesting = { SystemClock.offsetMs += 100L }
        val exactDuringValRes = checkRev("clean", nowMs = interCrl.nextUpdate.time - 100L, timeoutMs = 5_000L)
        expect("CRL reaching exact nextUpdate during validation rejected", RevocationCheck.RESULT_UNAVAILABLE, exactDuringValRes.code)
    } finally {
        RevocationCheck.crlValidateHookForTesting = null
    }

    // 7. Stapled OCSP (good, revoked, stale, corrupt) with ZERO network traffic.
    val stapleGood = File("staple_good.der").readBytes()
    val stapleRevoked = File("staple_revoked.der").readBytes()
    expect("stapled OCSP good", RevocationCheck.RESULT_OK, checkRev("staple-leaf", ocsp = stapleGood).code)
    expect("stapled OCSP revoked", RevocationCheck.RESULT_REVOKED, checkRev("staple-leaf", ocsp = stapleRevoked).code)
    expect("stapled OCSP stale", RevocationCheck.RESULT_REVOKED, checkRev("staple-leaf", ocsp = stapleGood, nowMs = now + 24L * 3_600_000L).code)
    expect("stapled OCSP corrupt bytes rejected", RevocationCheck.RESULT_REVOKED, checkRev("staple-leaf", ocsp = byteArrayOf(1, 2, 3, 4)).code)
    expect("stapled OCSP made zero live HTTP requests", true, hits.keys.none { it.startsWith("staple-leaf") })
    try {
        RevocationCheck.ocspVerifyHookForTesting = { Thread.sleep(300) }
        val stapleTimeoutStart = System.nanoTime()
        val stapleTimeoutRes = checkRev("staple-leaf", ocsp = stapleGood, timeoutMs = 120L)
        val stapleTimeoutMs = (System.nanoTime() - stapleTimeoutStart) / 1_000_000L
        expect("slow stapled OCSP bounded by deadline -> timed out", RevocationCheck.RESULT_TIMED_OUT, stapleTimeoutRes.code)
        expect("slow stapled OCSP returned near deadline ($stapleTimeoutMs ms)", true, stapleTimeoutMs in 80..260)

        // Revoked stapled OCSP whose validation outlives the deadline must
        // report TIMED_OUT rather than leaking REVOKED past the call budget.
        val revStapleTimeoutRes = checkRev("staple-leaf", ocsp = stapleRevoked, timeoutMs = 120L)
        expect("slow revoked stapled OCSP returns timed out (not revoked)", RevocationCheck.RESULT_TIMED_OUT, revStapleTimeoutRes.code)
    } finally {
        RevocationCheck.ocspVerifyHookForTesting = null
    }

    // Revoked CRL (both cached and freshly fetched) whose validation crosses
    // the call deadline must report TIMED_OUT rather than REVOKED.
    expect("prime revoked CRL in cache", RevocationCheck.RESULT_REVOKED, checkRev("revoked").code)
    try {
        RevocationCheck.crlValidateHookForTesting = { SystemClock.offsetMs += 2_000L }
        expect("cached revoked CRL crossing deadline returns timed out", RevocationCheck.RESULT_TIMED_OUT, checkRev("revoked", timeoutMs = 500L).code)
        RevocationCheck.clearCacheForTesting()
        expect("fetched revoked CRL crossing deadline returns timed out", RevocationCheck.RESULT_TIMED_OUT, checkRev("revoked", timeoutMs = 500L).code)
    } finally {
        RevocationCheck.crlValidateHookForTesting = null
    }

    // Post-download CRL parse cancellation: when the caller times out after
    // the HTTP body arrives, abortConnectionTask interrupts the worker and
    // downloadAndParseCrl aborts before decode/caching.
    RevocationCheck.clearCacheForTesting()
    val cleanBeforeCancelParse = hits["clean"]?.get() ?: 0
    val parseInterrupted = AtomicInteger()
    try {
        RevocationCheck.crlPostDownloadHookForTesting = {
            try {
                Thread.sleep(400)
            } catch (_: InterruptedException) {
                parseInterrupted.incrementAndGet()
                Thread.currentThread().interrupt()
            }
        }
        val cancelParseRes = checkRev("clean", timeoutMs = 100L)
        expect("CRL timing out post-download returns timed out", RevocationCheck.RESULT_TIMED_OUT, cancelParseRes.code)
        Thread.sleep(60)
        expect("post-download CRL worker was interrupted on cancel", 1, parseInterrupted.get())
    } finally {
        RevocationCheck.crlPostDownloadHookForTesting = null
    }
    expect("cancelled CRL parse was not cached and refetches cleanly", RevocationCheck.RESULT_OK, checkRev("clean").code)
    expect("post-cancel CRL recovery fetched HTTP again", cleanBeforeCancelParse + 2, hits["clean"]?.get())

    // 8. Live OCSP-only & CRL-to-OCSP fallback (direct POST on isolated OCSP pool).
    val postBefore = ocspPostCount.get()
    expect("live OCSP-only good", RevocationCheck.RESULT_OK, checkRev("ocsp-good").code)
    expect("live OCSP-only revoked", RevocationCheck.RESULT_REVOKED, checkRev("ocsp-revoked").code)
    expect("live OCSP used HTTP POST", true, ocspPostCount.get() >= postBefore + 2)

    // Equivalent-DN OCSP: leaf.issuer (UTF8String "equiv  ca") != issuer.subject
    // DER bytes (PrintableString "Equiv CA") while canonically equal. Both
    // buildOcspRequestDer and offline PKIX validation must hash leaf.issuer DER.
    val equivLeaf = cert("ocsp-equiv-good")
    val equivIssuer = cert("equiv_inter")
    expect("equiv-DN leaf issuer equals issuer subject canonically", true, equivLeaf.issuerX500Principal == equivIssuer.subjectX500Principal)
    expect("equiv-DN leaf issuer DER differs from issuer subject DER", false, equivLeaf.issuerX500Principal.encoded.contentEquals(equivIssuer.subjectX500Principal.encoded))
    expect("live OCSP equiv-DN good (CA-signed)", RevocationCheck.RESULT_OK, checkRev("ocsp-equiv-good", issuerName = "equiv_inter").code)
    expect("live OCSP equiv-DN revoked (delegated signer)", RevocationCheck.RESULT_REVOKED, checkRev("ocsp-equiv-revoked", issuerName = "equiv_inter").code)
    val equivStapleGood = File("equiv_staple_good_deleg.der").readBytes()
    val equivStapleRev = File("equiv_staple_rev_ca.der").readBytes()
    val equivStapleUntrusted = File("equiv_staple_untrusted.der").readBytes()
    expect("stapled OCSP equiv-DN good (delegated signer)", RevocationCheck.RESULT_OK, checkRev("ocsp-equiv-good", issuerName = "equiv_inter", ocsp = equivStapleGood).code)
    expect("stapled OCSP equiv-DN revoked (CA-signed)", RevocationCheck.RESULT_REVOKED, checkRev("ocsp-equiv-revoked", issuerName = "equiv_inter", ocsp = equivStapleRev).code)
    expect("stapled OCSP equiv-DN untrusted signer rejected", RevocationCheck.RESULT_REVOKED, checkRev("ocsp-equiv-good", issuerName = "equiv_inter", ocsp = equivStapleUntrusted).code)
    expect("AndroidCertVerifier equiv-DN live OCSP good -> 0", "0", verifyAndroid("ocsp-equiv-good", "equiv_inter"))
    expect("AndroidCertVerifier equiv-DN live OCSP revoked -> 5", true, verifyAndroid("ocsp-equiv-revoked", "equiv_inter").startsWith("5:"))
    expect("AndroidCertVerifier CA-leaf CA-only CRL clean -> 0", "0", verifyAndroid("ca-leaf-ca-crl-clean", "intermediate"))
    expect("AndroidCertVerifier CA-leaf CA-only CRL revoked -> 5", true, verifyAndroid("ca-leaf-ca-crl-revoked", "intermediate").startsWith("5:"))

    // CA-flagged TLS leaves (basicConstraints = CA:TRUE) must NOT bypass
    // stapled or live OCSP revocation checks.
    val caStapleGood = File("ca_leaf_staple_good.der").readBytes()
    val caStapleRevoked = File("ca_leaf_staple_revoked.der").readBytes()
    expect("CA-leaf live OCSP good", RevocationCheck.RESULT_OK, checkRev("ca-leaf-ocsp-good").code)
    expect("CA-leaf live OCSP revoked", RevocationCheck.RESULT_REVOKED, checkRev("ca-leaf-ocsp-revoked").code)
    expect("CA-leaf live OCSP corrupt rejected", RevocationCheck.RESULT_UNAVAILABLE, checkRev("ca-leaf-ocsp-corrupt").code)
    expect("CA-leaf stapled OCSP good", RevocationCheck.RESULT_OK, checkRev("ca-leaf-ocsp-good", ocsp = caStapleGood).code)
    expect("CA-leaf stapled OCSP revoked", RevocationCheck.RESULT_REVOKED, checkRev("ca-leaf-ocsp-revoked", ocsp = caStapleRevoked).code)
    expect("CA-leaf stapled OCSP corrupt rejected", RevocationCheck.RESULT_REVOKED, checkRev("ca-leaf-ocsp-good", ocsp = byteArrayOf(1, 2, 3, 4)).code)
    expect("AndroidCertVerifier CA-leaf live OCSP revoked -> 5", true, verifyAndroid("ca-leaf-ocsp-revoked", "intermediate").startsWith("5:"))
    expect("AndroidCertVerifier CA-leaf stapled OCSP corrupt -> 5", true, verifyAndroid("ca-leaf-ocsp-good", "intermediate", ocsp = byteArrayOf(1, 2, 3, 4)).startsWith("5:"))
    try {
        RevocationCheck.ocspVerifyHookForTesting = { Thread.sleep(350) }
        val liveValStart = System.nanoTime()
        val liveValRes = checkRev("ocsp-good", timeoutMs = 150L)
        val liveValMs = (System.nanoTime() - liveValStart) / 1_000_000L
        expect("slow live OCSP validation bounded by deadline -> timed out", RevocationCheck.RESULT_TIMED_OUT, liveValRes.code)
        expect("slow live OCSP validation returned near deadline ($liveValMs ms)", true, liveValMs in 100..300)
    } finally {
        RevocationCheck.ocspVerifyHookForTesting = null
    }

    val fail503BeforeBoth = hits["fail-503"]?.get() ?: 0
    expect("CRL unavailable falls back to reachable OCSP (good)", RevocationCheck.RESULT_OK, checkRev("both-crl-fail-ocsp-good").code)
    expect("CRL->OCSP good tried CRL first", fail503BeforeBoth + 1, hits["fail-503"]?.get())
    expect("CRL->OCSP good queried OCSP responder", 1, hits["both-crl-fail-ocsp-good"]?.get())
    expect("CRL unavailable falls back to reachable OCSP (revoked)", RevocationCheck.RESULT_REVOKED, checkRev("both-crl-fail-ocsp-revoked").code)
    expect("CRL unavailable + stalled OCSP times out", RevocationCheck.RESULT_TIMED_OUT, checkRev("both-crl-fail-ocsp-stall", timeoutMs = 350L).code)

    // 4 non-interruptible slow OCSP validations that time out must NOT block
    // immediate healthy stapled or live OCSP checks (separate ocspVerifyThreads
    // with overflow capacity, isolated from HTTP ocspThreads).
    val slowVerifyEntered = CountDownLatch(4)
    val releaseSlowVerify = CountDownLatch(1)
    val slowVerifyOutcomes = Collections.synchronizedList(mutableListOf<Int>())
    val slowVerifyThreads = try {
        RevocationCheck.ocspVerifyHookForTesting = {
            slowVerifyEntered.countDown()
            val end = System.nanoTime() + 400_000_000L
            while (releaseSlowVerify.count > 0 && System.nanoTime() < end) {
                try {
                    Thread.sleep(20)
                } catch (_: InterruptedException) {
                    // Simulate non-interruptible PKIX work ignoring interrupt.
                }
            }
        }
        val callers = (0 until 4).map {
            thread { slowVerifyOutcomes += checkRev("staple-leaf", ocsp = stapleGood, timeoutMs = 90L).code }
        }
        slowVerifyEntered.await(2, java.util.concurrent.TimeUnit.SECONDS)
        callers.forEach { it.join() }
        RevocationCheck.ocspVerifyHookForTesting = null
        // All 4 timed-out workers are still running; healthy stapled + live OCSP must still succeed immediately.
        expect("healthy stapled OCSP succeeds while 4 timed-out validations are busy", RevocationCheck.RESULT_OK, checkRev("staple-leaf", ocsp = stapleGood, timeoutMs = 500L).code)
        expect("healthy live OCSP succeeds while 4 timed-out validations are busy", RevocationCheck.RESULT_OK, checkRev("ocsp-good", timeoutMs = 1_500L).code)
        expect("at most 8 OCSP verify threads active", true, countThreads("nts-ocsp-verify") <= 8)
        callers
    } finally {
        RevocationCheck.ocspVerifyHookForTesting = null
        releaseSlowVerify.countDown()
    }
    expect("all 4 non-interruptible slow OCSP checks timed out", List(4) { RevocationCheck.RESULT_TIMED_OUT }, slowVerifyOutcomes.toList())
    slowVerifyThreads.forEach { it.join() }

    // 6 concurrent stalled OCSP requests exceed MAX_OCSP_THREADS=4 but must NOT
    // starve an unrelated fresh CRL fetch or a stapled OCSP check.
    RevocationCheck.clearCacheForTesting()
    val cleanBeforeOcspBurst = hits["clean"]?.get() ?: 0
    val ocspBurstOutcomes = Collections.synchronizedList(mutableListOf<Int>())
    val ocspBurstStart = System.nanoTime()
    val ocspBurstThreads = (0 until 6).map {
        thread { ocspBurstOutcomes += checkRev("ocsp-stall", timeoutMs = 450L).code }
    }
    Thread.sleep(80)
    val crlDuringOcspStall = checkRev("clean", timeoutMs = 1_500L)
    val stapleDuringOcspStall = checkRev("staple-leaf", ocsp = stapleGood, timeoutMs = 500L)
    ocspBurstThreads.forEach { it.join() }
    val ocspBurstMs = (System.nanoTime() - ocspBurstStart) / 1_000_000L
    expect("CRL fetch succeeds while OCSP pool is saturated", RevocationCheck.RESULT_OK, crlDuringOcspStall.code)
    expect("stapled OCSP succeeds while HTTP OCSP pool is saturated", RevocationCheck.RESULT_OK, stapleDuringOcspStall.code)
    expect("CRL fetch during OCSP stall sent fresh HTTP", cleanBeforeOcspBurst + 1, hits["clean"]?.get())
    expect("all 6 stalled OCSP checks time out", List(6) { RevocationCheck.RESULT_TIMED_OUT }, ocspBurstOutcomes.toList())
    expect("stalled OCSP burst bounded ($ocspBurstMs ms)", true, ocspBurstMs in 350..1_800)
    expect("at most 4 OCSP worker threads active", true, countThreads("nts-ocsp-check") <= 4)

    // Bounded worker queue backpressure: fill all 4 OCSP HTTP workers + all 32
    // queue slots (36 total) with stalled tasks and verify overflow fails fast
    // with RESULT_TIMED_OUT ("worker queue saturated") without throwing.
    val queueFillCount = 4 + RevocationCheck.MAX_OCSP_QUEUE
    val queueFloodThreads = (0 until queueFillCount).map {
        thread { checkRev("ocsp-stall", timeoutMs = 2_000L) }
    }
    val waitFullEnd = System.nanoTime() + 1_500_000_000L
    while (RevocationCheck.ocspQueueSizeForTesting() < RevocationCheck.MAX_OCSP_QUEUE &&
        System.nanoTime() < waitFullEnd
    ) {
        Thread.sleep(10)
    }
    val overflowStart = System.nanoTime()
    val overflowRes = checkRev("ocsp-stall", timeoutMs = 2_000L)
    val overflowMs = (System.nanoTime() - overflowStart) / 1_000_000L
    expect("OCSP queue overflow returns timed out", RevocationCheck.RESULT_TIMED_OUT, overflowRes.code)
    expect("OCSP queue overflow reports queue saturation (${overflowRes.message})", true, overflowRes.message?.contains("queue saturated") == true)
    expect("OCSP queue overflow failed fast ($overflowMs ms)", true, overflowMs < 200)
    releaseOcspStalls.countDown()
    queueFloodThreads.forEach { it.join() }

    // 9. Suspend-inclusive clock (deep sleep expiry of cache TTL and waits) + >5m timeout range.
    val startNow = RevocationCheck.monotonicClockMs()
    val tenMinDeadline = RevocationCheck.resolveAbsoluteDeadlineMs(startNow + 600_000L, startNow)
    expect("10-minute timeout is not truncated to 5 minutes", true, RevocationCheck.remainingMs(tenMinDeadline) > 550_000L)
    val maxDartDeadline = RevocationCheck.resolveAbsoluteDeadlineMs(startNow + 0xFFFF_FFFFL, startNow)
    expect("u32 max timeout preserved without overflow", true, RevocationCheck.remainingMs(maxDartDeadline) > 0xFFFF_0000L)

    RevocationCheck.clearCacheForTesting()
    val cleanBeforeSleep = hits["clean"]?.get() ?: 0
    expect("cache prime before simulated suspend", RevocationCheck.RESULT_OK, checkRev("clean").code)
    expect("cache prime hit HTTP", cleanBeforeSleep + 1, hits["clean"]?.get())
    SystemClock.offsetMs += RevocationCheck.CACHE_TTL_MS + 1_000L
    expect("CRL cache expires across simulated suspend", RevocationCheck.RESULT_OK, checkRev("clean").code)
    expect("expired CRL refetched after simulated suspend", cleanBeforeSleep + 2, hits["clean"]?.get())

    var sleepWaitRes = -1
    val sleepThread = thread { sleepWaitRes = checkRev("sleep-wait", timeoutMs = 3_000L).code }
    Thread.sleep(80)
    SystemClock.offsetMs += 5_000L
    sleepThread.join()
    expect("wait expires across simulated suspend", RevocationCheck.RESULT_TIMED_OUT, sleepWaitRes)

    // 10. AndroidCertVerifier end-to-end checks (including unknown anchor fail-closed & shared deadline).
    RevocationCheck.clearCacheForTesting()
    expect("AndroidCertVerifier clean ECDSA chain -> 0", "0", verifyAndroid("clean", "intermediate"))
    expect("AndroidCertVerifier derived ECDHE_ECDSA authType for EC leaf", "ECDHE_ECDSA", ChainResolver.lastAuthType)
    expect("AndroidCertVerifier clean RSA digitalSignature-only leaf -> 0", "0", verifyAndroid("rsa-leaf", "intermediate"))
    expect("AndroidCertVerifier derived ECDHE_RSA authType for RSA leaf", "ECDHE_RSA", ChainResolver.lastAuthType)
    expect("AndroidCertVerifier clean RSA dual digitalSignature+keyEncipherment leaf -> 0", "0", verifyAndroid("rsa-dual-ku", "intermediate"))
    RevocationCheck.clearCacheForTesting()
    val cleanHitsBeforeKeyUsage = hits["clean"]?.get() ?: 0
    val keyEncOnlyRes = verifyAndroid("key-enc-only", "intermediate")
    expect("AndroidCertVerifier RSA keyEncipherment-only leaf rejected -> 7", true, keyEncOnlyRes.startsWith("7:") && keyEncOnlyRes.contains("digitalSignature"))
    val ecKeyAgreeRes = verifyAndroid("ec-key-agree-only", "intermediate")
    expect("AndroidCertVerifier EC keyAgreement-only leaf rejected -> 7", true, ecKeyAgreeRes.startsWith("7:") && ecKeyAgreeRes.contains("digitalSignature"))
    val caOnlyLeafRes = verifyAndroid("root")
    expect("AndroidCertVerifier CA cert without digitalSignature rejected as leaf -> 7", true, caOnlyLeafRes.startsWith("7:") && caOnlyLeafRes.contains("digitalSignature"))
    expect("KeyUsage rejection short-circuits before CRL HTTP fetch", cleanHitsBeforeKeyUsage, hits["clean"]?.get() ?: 0)
    expect("AndroidCertVerifier revoked chain -> 5", true, verifyAndroid("revoked", "intermediate").startsWith("5:"))
    expect("AndroidCertVerifier unavailable CRL -> 8", true, verifyAndroid("missing", "intermediate").startsWith("8:"))
    expect("AndroidCertVerifier stalled CRL -> 9", true, verifyAndroid("stall0", "intermediate", timeoutMs = 300L).startsWith("9:"))
    expect("AndroidCertVerifier user root skips unstapled revocation -> 0", "0", verifyAndroid("user-missing", "user_inter"))
    expect("AndroidCertVerifier directly trusted user leaf skips unstapled revocation -> 0", "0", verifyAndroid("direct_user_leaf"))
    expect("AndroidCertVerifier directly trusted system leaf fails closed without issuer -> 8", true, verifyAndroid("direct_sys_leaf").startsWith("8:"))
    expect("AndroidCertVerifier unclassified root still checks revocation -> 5", true, verifyAndroid("unknown-revoked", "unknown_inter").startsWith("5:"))
    expect("AndroidCertVerifier user root still rejects bad staple -> 5", true, verifyAndroid("user-missing", "user_inter", ocsp = byteArrayOf(1, 2, 3, 4)).startsWith("5:"))
    expect("AndroidCertVerifier system root rejects revoked staple -> 5", true, verifyAndroid("staple-leaf", "intermediate", ocsp = stapleRevoked).startsWith("5:"))
    expect("AndroidCertVerifier expired leaf -> 2", true, verifyAndroid("clean", "intermediate", nowMs = now + 10L * 86_400_000L).startsWith("2:"))
    expect("AndroidCertVerifier not-yet-valid leaf -> 3", true, verifyAndroid("clean", "intermediate", nowMs = now - 10L * 86_400_000L).startsWith("3:"))
    expect("AndroidCertVerifier wrong EKU -> 7", true, verifyAndroid("client-eku", "intermediate").startsWith("7:"))
    expect("AndroidCertVerifier untrusted chain -> 4", true, verifyAndroid("clean", "other_ca").startsWith("4:"))
    expect("AndroidCertVerifier empty chain -> 6", true, AndroidCertVerifier.verifyCertificateChain("nts.example.test", null, now, RevocationCheck.monotonicClockMs() + 5_000L, emptyArray()).startsWith("6:"))
    expect("AndroidCertVerifier trailing DER bytes -> 6", true, AndroidCertVerifier.verifyCertificateChain("nts.example.test", null, now, RevocationCheck.monotonicClockMs() + 5_000L, arrayOf(cert("clean").encoded + byteArrayOf(0))).startsWith("6:"))

    // Absolute deadline preservation across JNI hand-off: an 80 ms remainder
    // followed by a 120 ms preemption/suspend delay before Kotlin entry MUST
    // immediately return CODE_TIMED_OUT without starting any verification or HTTP.
    RevocationCheck.clearCacheForTesting()
    val cleanHitsBeforePreempt = hits["clean"]?.get() ?: 0
    val preemptDeadline = RevocationCheck.monotonicClockMs() + 80L
    SystemClock.offsetMs += 120L
    expect(
        "AndroidCertVerifier preemption/suspend past absolute deadline before entry -> 9",
        true,
        verifyAndroidAtDeadline("clean", "intermediate", nowMs = now, deadlineBoottimeMs = preemptDeadline).startsWith("9:"),
    )
    expect("delayed entry past deadline made zero HTTP CRL requests", cleanHitsBeforePreempt, hits["clean"]?.get() ?: 0)

    // Partial delay before Kotlin entry deducts elapsed time from remaining budget:
    // 280 ms deadline minus 180 ms hand-off delay leaves only ~100 ms for stall0.
    val partialDeadline = RevocationCheck.monotonicClockMs() + 280L
    SystemClock.offsetMs += 180L
    val partialStart = System.nanoTime()
    val partialRes = verifyAndroidAtDeadline("stall0", "intermediate", nowMs = now, deadlineBoottimeMs = partialDeadline)
    val partialMs = (System.nanoTime() - partialStart) / 1_000_000L
    expect("AndroidCertVerifier partial delay before entry still times out -> 9", true, partialRes.startsWith("9:"))
    expect("partial delay before entry bounded by remaining ~100ms ($partialMs ms)", true, partialMs in 50..210)

    // Sentinels: DEADLINE_UNBOUNDED_MS (-1) applies 15 s safety cap; DEADLINE_EXPIRED_MS (-2) fails immediately;
    // boot instant 0 is a valid absolute deadline (not misread as unbounded).
    expect("AndroidCertVerifier DEADLINE_UNBOUNDED_MS (-1) succeeds -> 0", "0", verifyAndroidAtDeadline("clean", "intermediate", nowMs = now, deadlineBoottimeMs = RevocationCheck.DEADLINE_UNBOUNDED_MS))
    expect("AndroidCertVerifier DEADLINE_EXPIRED_MS (-2) fails immediately -> 9", true, verifyAndroidAtDeadline("clean", "intermediate", nowMs = now, deadlineBoottimeMs = RevocationCheck.DEADLINE_EXPIRED_MS).startsWith("9:"))
    expect("resolveAbsoluteDeadlineMs preserves boot instant 0 as absolute (not unbounded)", 0L, RevocationCheck.resolveAbsoluteDeadlineMs(0L, startClockMs = 0L))

    try {
        ChainResolver.chainDelayMs = 500L
        val slowChainStart = System.nanoTime()
        val slowChainRes = verifyAndroid("clean", "intermediate", timeoutMs = 150L)
        val slowChainMs = (System.nanoTime() - slowChainStart) / 1_000_000L
        expect(
            "AndroidCertVerifier slow chain validation exhausts shared deadline -> 9",
            true,
            slowChainRes.startsWith("9:"),
        )
        expect(
            "AndroidCertVerifier slow chain validation returns near deadline without blocking for 500ms ($slowChainMs ms)",
            true,
            slowChainMs in 100..280,
        )
        // CRL expiring during chain validation (with call budget still remaining)
        // must be rejected against the advanced timestamp rather than stale entry nowMs.
        ChainResolver.chainDelayMs = 250L
        RevocationCheck.clearCacheForTesting()
        val chainExpireNow = interCrl.nextUpdate.time - 100L
        val chainExpireRes = verifyAndroid("clean", "intermediate", nowMs = chainExpireNow, timeoutMs = 3_000L)
        expect(
            "AndroidCertVerifier rejects CRL expiring during chain validation -> 8 ($chainExpireRes)",
            true,
            chainExpireRes.startsWith("8:") && chainExpireRes.contains("nextUpdate"),
        )
    } finally {
        ChainResolver.chainDelayMs = 0L
    }

    // Direct awaitTaskWithDeadline coverage across completion, expiry, failure,
    // timeout, cancellation, and interrupt branches.
    val awaitNow = RevocationCheck.monotonicClockMs()
    val aborts = AtomicInteger(0)
    fun awaitProbe(task: FutureTask<String>, deadlineMs: Long): String =
        RevocationCheck.awaitTaskWithDeadline(
            task = task,
            deadlineMs = deadlineMs,
            label = "probe",
            onAbort = { aborts.incrementAndGet() },
            onTimedOut = { "TIMED_OUT:$it" },
            onFailure = { "FAILED:$it" },
        )
    val okTask = FutureTask(Callable { "OK" }).also { it.run() }
    expect("awaitTaskWithDeadline ok before deadline", "OK", awaitProbe(okTask, awaitNow + 5_000L))
    expect("awaitTaskWithDeadline ok does not abort", 0, aborts.get())
    val savedClock = RevocationCheck.monotonicClockMs
    try {
        val lateOkReads = AtomicInteger(0)
        RevocationCheck.monotonicClockMs = { if (lateOkReads.getAndIncrement() == 0) 1_000L else 3_000L }
        val lateTask = FutureTask(Callable { "OK" }).also { it.run() }
        expect("awaitTaskWithDeadline ok after deadline -> timed out", "TIMED_OUT:probe timed out", awaitProbe(lateTask, 2_000L))
        RevocationCheck.monotonicClockMs = savedClock
        val failTask = FutureTask(Callable<String> { throw RuntimeException("boom") }).also { it.run() }
        expect("awaitTaskWithDeadline ExecutionException before deadline", "FAILED:boom", awaitProbe(failTask, RevocationCheck.monotonicClockMs() + 5_000L))
        val lateFailReads = AtomicInteger(0)
        RevocationCheck.monotonicClockMs = { if (lateFailReads.getAndIncrement() == 0) 1_000L else 3_000L }
        val lateFailTask = FutureTask(Callable<String> { throw RuntimeException("late boom") }).also { it.run() }
        expect("awaitTaskWithDeadline ExecutionException after deadline -> timed out", "TIMED_OUT:probe timed out", awaitProbe(lateFailTask, 2_000L))
        expect("awaitTaskWithDeadline late completion/failure do not abort", 0, aborts.get())
    } finally {
        RevocationCheck.monotonicClockMs = savedClock
    }
    val blockedTask = FutureTask(Callable { Thread.sleep(5_000L); "OK" })
    expect("awaitTaskWithDeadline timeout aborts once", "TIMED_OUT:probe timed out", awaitProbe(blockedTask, RevocationCheck.monotonicClockMs() + 50L))
    expect("awaitTaskWithDeadline timeout abort count", 1, aborts.get())
    val cancelledTask = FutureTask(Callable { "OK" }).also { it.cancel(true) }
    expect("awaitTaskWithDeadline CancellationException -> timed out", "TIMED_OUT:probe cancelled", awaitProbe(cancelledTask, RevocationCheck.monotonicClockMs() + 5_000L))
    val intrStarted = CountDownLatch(1)
    var intrOutcome = ""
    var intrRestored = false
    val intrWaiter = thread {
        val t = FutureTask(Callable { Thread.sleep(5_000L); "OK" })
        intrStarted.countDown()
        intrOutcome = awaitProbe(t, RevocationCheck.monotonicClockMs() + 5_000L)
        intrRestored = Thread.interrupted()
    }
    intrStarted.await()
    Thread.sleep(40)
    intrWaiter.interrupt()
    intrWaiter.join()
    expect("awaitTaskWithDeadline InterruptedException -> timed out", "TIMED_OUT:probe interrupted", intrOutcome)
    expect("awaitTaskWithDeadline restores interrupt flag", true, intrRestored)
    expect("awaitTaskWithDeadline interrupt abort count", 2, aborts.get())

    // Verify caller-specific onFailure / post-deadline timeout mapping.
    try {
        ChainResolver.onCheckServerTrusted = { throw RuntimeException("simulated chain worker crash") }
        expect("AndroidCertVerifier chain ExecutionException before deadline -> 4", true, verifyAndroid("clean", "intermediate", timeoutMs = 5_000L).startsWith("4:"))
        ChainResolver.onCheckServerTrusted = {
            SystemClock.offsetMs += 5_000L
            throw RuntimeException("simulated chain worker crash after expiry")
        }
        expect("AndroidCertVerifier chain ExecutionException after deadline -> 9", true, verifyAndroid("clean", "intermediate", timeoutMs = 1_000L).startsWith("9:"))
    } finally {
        ChainResolver.onCheckServerTrusted = null
    }
    try {
        RevocationCheck.ocspVerifyHookForTesting = { throw RuntimeException("simulated ocsp verify crash") }
        expect("stapled OCSP verify ExecutionException before deadline -> revoked", RevocationCheck.RESULT_REVOKED, checkRev("staple-leaf", ocsp = stapleGood, timeoutMs = 5_000L).code)
        expect("live OCSP verify ExecutionException before deadline -> unavailable", RevocationCheck.RESULT_UNAVAILABLE, checkRev("ocsp-good", timeoutMs = 5_000L).code)
        RevocationCheck.ocspVerifyHookForTesting = {
            SystemClock.offsetMs += 5_000L
            throw RuntimeException("simulated ocsp verify crash after expiry")
        }
        expect("stapled OCSP verify ExecutionException after deadline -> timed out", RevocationCheck.RESULT_TIMED_OUT, checkRev("staple-leaf", ocsp = stapleGood, timeoutMs = 1_000L).code)
        expect("live OCSP verify ExecutionException after deadline -> timed out", RevocationCheck.RESULT_TIMED_OUT, checkRev("ocsp-good", timeoutMs = 1_000L).code)
        expect("AndroidCertVerifier stapled OCSP verify ExecutionException after deadline -> 9", true, verifyAndroid("staple-leaf", "intermediate", ocsp = stapleGood, timeoutMs = 1_000L).startsWith("9:"))
    } finally {
        RevocationCheck.ocspVerifyHookForTesting = null
    }
    try {
        RevocationCheck.clearCacheForTesting()
        RevocationCheck.crlPostDownloadHookForTesting = { throw RuntimeException("simulated crl worker crash") }
        expect("CRL worker ExecutionException before deadline -> unavailable", RevocationCheck.RESULT_UNAVAILABLE, checkRev("clean", timeoutMs = 5_000L).code)
        RevocationCheck.clearCacheForTesting()
        RevocationCheck.crlPostDownloadHookForTesting = {
            SystemClock.offsetMs += 5_000L
            throw RuntimeException("simulated crl worker crash after expiry")
        }
        expect("CRL worker ExecutionException after deadline -> timed out", RevocationCheck.RESULT_TIMED_OUT, checkRev("clean", timeoutMs = 1_000L).code)
        RevocationCheck.clearCacheForTesting()
        expect("AndroidCertVerifier CRL worker ExecutionException after deadline -> 9", true, verifyAndroid("clean", "intermediate", timeoutMs = 1_000L).startsWith("9:"))
    } finally {
        RevocationCheck.crlPostDownloadHookForTesting = null
    }

    // Non-interruptible chain-validation worker isolation & hard resource cap:
    // 1) 8 stuck workers that ignore interrupts must time out cleanly without
    //    starving subsequent healthy handshakes (overflow threads 9..16 handle
    //    live work immediately).
    // 2) Blocking all 16 workers triggers fail-closed pool-exhaustion timeout
    //    immediately and recovers cleanly once the stuck workers exit.
    val chainStuck8Entered = CountDownLatch(8)
    val releaseChainStuck8 = CountDownLatch(1)
    val chainStuck8Outcomes = Collections.synchronizedList(mutableListOf<String>())
    try {
        ChainResolver.onCheckServerTrusted = {
            chainStuck8Entered.countDown()
            val end = System.nanoTime() + 3_000_000_000L
            while (releaseChainStuck8.count > 0 && System.nanoTime() < end) {
                try {
                    Thread.sleep(20)
                } catch (_: InterruptedException) {
                    // Simulate non-interruptible Conscrypt work ignoring interrupt.
                }
            }
        }
        val callers8 = (0 until 8).map {
            thread { chainStuck8Outcomes += verifyAndroid("clean", "intermediate", timeoutMs = 100L) }
        }
        expect("8 non-interruptible chain workers entered", true, chainStuck8Entered.await(2, java.util.concurrent.TimeUnit.SECONDS))
        callers8.forEach { it.join() }
        ChainResolver.onCheckServerTrusted = null
        expect("all 8 non-interruptible chain checks timed out -> 9", true, chainStuck8Outcomes.size == 8 && chainStuck8Outcomes.all { it.startsWith("9:") })
        expect("8 abandoned chain workers accounted while blocked", 8, AndroidCertVerifier.abandonedChainWorkersForTesting())
        expect("healthy handshake still succeeds while 8 non-interruptible workers are blocked -> 0", "0", verifyAndroid("clean", "intermediate", timeoutMs = 1_500L))
        expect("chain verify thread count stays <= 16", true, countThreads("nts-chain-verify") <= AndroidCertVerifier.MAX_CHAIN_VERIFY_THREADS)
    } finally {
        ChainResolver.onCheckServerTrusted = null
        releaseChainStuck8.countDown()
    }
    val waitRecover8End = System.nanoTime() + 2_000_000_000L
    while (AndroidCertVerifier.abandonedChainWorkersForTesting() > 0 && System.nanoTime() < waitRecover8End) {
        Thread.sleep(10)
    }
    expect("abandoned chain worker count returns to 0 after release", 0, AndroidCertVerifier.abandonedChainWorkersForTesting())

    val chainStuck16Entered = CountDownLatch(AndroidCertVerifier.MAX_CHAIN_VERIFY_THREADS)
    val releaseChainStuck16 = CountDownLatch(1)
    try {
        ChainResolver.onCheckServerTrusted = {
            chainStuck16Entered.countDown()
            val end = System.nanoTime() + 3_000_000_000L
            while (releaseChainStuck16.count > 0 && System.nanoTime() < end) {
                try {
                    Thread.sleep(20)
                } catch (_: InterruptedException) {
                }
            }
        }
        // Saturate 8 live + 8 overflow threads in two waves of 8.
        val wave1 = (0 until 8).map {
            thread { verifyAndroid("clean", "intermediate", timeoutMs = 100L) }
        }
        wave1.forEach { it.join() }
        val wave2 = (0 until 8).map {
            thread { verifyAndroid("clean", "intermediate", timeoutMs = 100L) }
        }
        expect("all 16 chain workers entered", true, chainStuck16Entered.await(2, java.util.concurrent.TimeUnit.SECONDS))
        wave2.forEach { it.join() }
        ChainResolver.onCheckServerTrusted = null
        expect("16 abandoned chain workers accounted at hard ceiling", AndroidCertVerifier.MAX_CHAIN_VERIFY_THREADS, AndroidCertVerifier.abandonedChainWorkersForTesting())
        val exhaustStart = System.nanoTime()
        val exhaustRes = verifyAndroid("clean", "intermediate", timeoutMs = 2_000L)
        val exhaustMs = (System.nanoTime() - exhaustStart) / 1_000_000L
        expect("exhausted chain pool fails closed with timeout -> 9 ($exhaustRes)", true, exhaustRes.startsWith("9:") && exhaustRes.contains("pool exhausted"))
        expect("exhausted chain pool fails fast ($exhaustMs ms)", true, exhaustMs < 200)
        expect("thread count never exceeds hard cap of 16", true, countThreads("nts-chain-verify") <= AndroidCertVerifier.MAX_CHAIN_VERIFY_THREADS)
    } finally {
        ChainResolver.onCheckServerTrusted = null
        releaseChainStuck16.countDown()
    }
    val waitRecover16End = System.nanoTime() + 2_000_000_000L
    while (AndroidCertVerifier.abandonedChainWorkersForTesting() > 0 && System.nanoTime() < waitRecover16End) {
        Thread.sleep(10)
    }
    expect("abandoned chain worker count returns to 0 after full exhaustion", 0, AndroidCertVerifier.abandonedChainWorkersForTesting())
    expect("healthy handshake succeeds after chain pool recovery -> 0", "0", verifyAndroid("clean", "intermediate", timeoutMs = 2_000L))

    // 11. Burst of 12 stalled checks exceeds MAX_CRL_THREADS=8; all time out cleanly within budget.
    stalled.set(0)
    val outcomes = Collections.synchronizedList(mutableListOf<Int>())
    val burstStart = System.nanoTime()
    val callers = (0 until 12).map { i ->
        thread { outcomes += checkRev("stall$i", timeoutMs = 450L).code }
    }
    callers.forEach { it.join() }
    val burstMs = (System.nanoTime() - burstStart) / 1_000_000L
    expect("all 12 stalled checks time out", List(12) { RevocationCheck.RESULT_TIMED_OUT }, outcomes.toList())
    expect("stalled burst within budget ($burstMs ms)", true, burstMs in 350..1_800)
    expect("at most 8 CRL worker threads active", true, countThreads("nts-revocation-check") <= 8)

    releaseStalls.countDown()
    // Clear cache before recovery check so we prove a fresh worker task & HTTP fetch succeed.
    RevocationCheck.clearCacheForTesting()
    val cleanBeforeRecovery = hits["clean"]?.get() ?: 0
    expect("later checks work after stall burst", RevocationCheck.RESULT_OK, checkRev("clean").code)
    expect("post-stall recovery performed fresh HTTP fetch", cleanBeforeRecovery + 1, hits["clean"]?.get())
    exitProcess(0)
}
EOF

kotlinc AndroidStubs.kt SystemClockStubs.kt TrustManagerStubs.kt Main.kt \
  "$REPO_ROOT/android/src/main/kotlin/com/nllewellyn/nts/RevocationCheck.kt" \
  "$REPO_ROOT/android/src/main/kotlin/com/nllewellyn/nts/AndroidCertVerifier.kt" \
  -include-runtime -d check.jar
java -cp check.jar MainKt
