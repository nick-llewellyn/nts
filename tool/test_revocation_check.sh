#!/bin/sh
# Runs android/.../RevocationCheck.kt and AndroidCertVerifier.kt on a desktop
# JVM against OpenSSL-generated X.509 chains, CRLs (including RFC 5280
# IssuingDistributionPoint shards), stapled/live OCSP responses, and a local
# HTTP server simulating stalls, trickle feeds, redirects, and size caps.
#
# RevocationCheck.kt is compiled unmodified using only standard Java APIs.
# AndroidCertVerifier.kt is compiled unmodified against shared stubs in
# tool/android_jvm_stubs/, driven by tool/revocation_harness/Main.kt.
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

# add_idp_ca <slug> <idp_body> [extra_sections]
add_idp_ca() {
  slug=$1; body=$2; extra=${3:-}
  cat >> ca.cnf <<EOF
[crl_idp_$slug]
database = index.txt
default_md = sha256
default_crl_days = 2
crl_extensions = ext_idp_$slug
[ext_idp_$slug]
issuingDistributionPoint = critical, @idp_${slug}_sect
[idp_${slug}_sect]
$body
EOF
  [ -z "$extra" ] || printf '%s\n' "$extra" >> ca.cnf
}

add_idp_ca match "fullname = @idp_match_uris
onlyuser = TRUE" "[idp_match_uris]
URI.0 = http://crl.test/idp-clean
URI.1 = http://crl.test/idp-revoked"
add_idp_ca wrong "fullname = URI:http://crl.test/other-shard
onlyuser = TRUE"
add_idp_ca ca_only "onlyCA = TRUE"
add_idp_ca mirror "fullname = URI:http://crl.test/dp-mirror-a-503
onlyuser = TRUE"
add_idp_ca overlap_c "fullname = URI:http://crl.test/dp-overlap-c-503
onlyuser = TRUE"
add_idp_ca ldap "fullname = @idp_ldap_uris
onlyuser = TRUE" "[idp_ldap_uris]
URI.0 = ldap://LDAP.TEST:389/cn=ca,dc=test"
add_idp_ca http_userinfo "fullname = URI:http://partition-b@crl.test/userinfo-http
onlyuser = TRUE"
add_idp_ca ftp_userinfo "fullname = URI:ftp://partition-b@crl.test/userinfo-ftp
onlyuser = TRUE"
add_idp_ca rfc822 "fullname = email:Status@ca.test
onlyuser = TRUE"

new_key() { openssl ecparam -name prime256v1 -genkey -noout -out "$1.key"; }

# self_signed <name> <cn> <ext>
self_signed() {
  sname=$1; scn=$2; sext=$3
  new_key "$sname"
  openssl req -x509 -new -config ca.cnf -extensions "$sext" -key "$sname.key" \
    -subj "/CN=$scn" -days 5 -sha256 -out "$sname.pem"
}

# issue <name> <issuer> <serial> <extension section> [extra openssl x509 args...]
issue() {
  iname=$1; iiss=$2; iser=$3; iext=$4; shift 4
  openssl req -new -config ca.cnf -key "$iname.key" -subj "/CN=$iname" -out "$iname.csr"
  openssl x509 -req -in "$iname.csr" -CA "$iiss.pem" -CAkey "$iiss.key" \
    -set_serial "$iser" -days 2 -sha256 -extfile ca.cnf -extensions "$iext" "$@" \
    -out "$iname.pem" 2>/dev/null
}

# issue_custom <name> [issuer]  (reads extension lines for [<name>] from stdin)
issue_custom() {
  cname=$1; ciss=${2:-intermediate}
  serial=$((serial + 1))
  {
    printf '[%s]\n' "$cname"
    cat
  } >> ca.cnf
  new_key "$cname"
  issue "$cname" "$ciss" "$serial" "$cname"
}

self_signed root system-root issuer
self_signed user_root user-root issuer
self_signed direct_user_leaf direct-user-leaf direct_leaf
self_signed direct_sys_leaf direct-sys-leaf direct_leaf
self_signed other_ca other-ca issuer
self_signed unknown_root unknown-root issuer

new_key intermediate; issue intermediate root 2 issuer
new_key no_crlsign_ca; issue no_crlsign_ca root 3 issuer_no_crlsign
new_key user_inter; issue user_inter user_root 4 issuer
new_key unknown_inter; issue unknown_inter unknown_root 5 issuer

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa_inter.key 2>/dev/null
issue rsa_inter root 6 issuer

# RSA leaf with digitalSignature-only KeyUsage (typical TLS 1.3 RSA leaf)
# to verify authType derivation selects ECDHE_RSA rather than static RSA,
# plus dual TLS 1.2/1.3 RSA leaf and negative KeyUsage leaves that must be
# rejected for TLS 1.3 even with serverAuth EKU and a valid chain/CRL.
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
issue_custom failover <<'EOF'
extendedKeyUsage = serverAuth
crlDistributionPoints = URI:http://crl.test/fail-503, URI:http://crl.test/clean
EOF

# Single DistributionPoint with two mirror URIs [dp-mirror-a-503, dp-mirror-b]
# where the CRL's IDP names ONLY dp-mirror-a-503 (valid per RFC 5280 §6.3.3).
issue_custom dp-mirror-failover <<'EOF'
extendedKeyUsage = serverAuth
crlDistributionPoints = dp_mirror_one_sect
[dp_mirror_one_sect]
fullname = @dp_mirror_uris
[dp_mirror_uris]
URI.0 = http://crl.test/dp-mirror-a-503
URI.1 = http://crl.test/dp-mirror-b
EOF

# Two DISTINCT DistributionPoints (DP1=[dp-mirror-a-503], DP2=[dp-mirror-b]).
issue_custom dp-two-shards <<'EOF'
extendedKeyUsage = serverAuth
crlDistributionPoints = dp_shard1_sect, dp_shard2_sect
[dp_shard1_sect]
fullname = URI:http://crl.test/dp-mirror-a-503
[dp_shard2_sect]
fullname = URI:http://crl.test/dp-mirror-b
EOF

# Overlapping DistributionPoints: DP1=[dp-overlap-a-503, dp-overlap-b] and
# DP2=[dp-overlap-b, dp-overlap-c-503].
issue_custom dp-overlap <<'EOF'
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

# Scheme/host-casing and default-port variants of the same URL.
issue_custom url-variants <<'EOF'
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

# Mixed-scheme DP (HTTP mirror + LDAP scope name).
for leaf in mixed-ldap-clean mixed-ldap-revoked; do
  issue_custom "$leaf" <<EOF
extendedKeyUsage = serverAuth
crlDistributionPoints = ${leaf}_sect
[${leaf}_sect]
fullname = @${leaf}_uris
[${leaf}_uris]
URI.0 = http://crl.test/mixed-ldap
URI.1 = ldap://ldap.test/cn=ca,dc=test
EOF
  [ "$leaf" != mixed-ldap-revoked ] || mixed_ldap_revoked_serial=$(printf '%X' "$serial")
done

# Mixed HTTP + directoryName DP (CN=Corp CA as UTF8String vs PrintableString).
issue_custom dir-equiv <<'EOF'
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

# HTTP and mixed HTTP/FTP userinfo scope-collision and exact-match leaves.
issue_custom userinfo-http-mismatch <<'EOF'
extendedKeyUsage = serverAuth
crlDistributionPoints = URI:http://partition-a@crl.test/userinfo-http
EOF
issue_custom userinfo-http-match <<'EOF'
extendedKeyUsage = serverAuth
crlDistributionPoints = URI:http://partition-b@CRL.TEST:80/userinfo-http
EOF
issue_custom userinfo-ftp-mismatch <<'EOF'
extendedKeyUsage = serverAuth
crlDistributionPoints = userinfo_ftp_mismatch_sect
[userinfo_ftp_mismatch_sect]
fullname = @userinfo_ftp_mismatch_uris
[userinfo_ftp_mismatch_uris]
URI.0 = http://crl.test/userinfo-ftp
URI.1 = ftp://partition-a@crl.test/userinfo-ftp
EOF
issue_custom userinfo-ftp-match <<'EOF'
extendedKeyUsage = serverAuth
crlDistributionPoints = userinfo_ftp_match_sect
[userinfo_ftp_match_sect]
fullname = @userinfo_ftp_match_uris
[userinfo_ftp_match_uris]
URI.0 = http://crl.test/userinfo-ftp
URI.1 = ftp://partition-b@CRL.TEST:21/userinfo-ftp
EOF

# Mixed HTTP + rfc822Name DP (domain case-insensitive, local-part case-sensitive).
for leaf in mixed-rfc822-clean mixed-rfc822-revoked; do
  issue_custom "$leaf" <<EOF
extendedKeyUsage = serverAuth
crlDistributionPoints = ${leaf}_sect
[${leaf}_sect]
fullname = @${leaf}_names
[${leaf}_names]
URI.0 = http://crl.test/mixed-rfc822
email.0 = Status@CA.TEST
EOF
  [ "$leaf" != mixed-rfc822-revoked ] || mixed_rfc822_revoked_serial=$(printf '%X' "$serial")
done
issue_custom mixed-rfc822-local-mismatch <<'EOF'
extendedKeyUsage = serverAuth
crlDistributionPoints = mixed_rfc822_local_mismatch_sect
[mixed_rfc822_local_mismatch_sect]
fullname = @mixed_rfc822_local_mismatch_names
[mixed_rfc822_local_mismatch_names]
URI.0 = http://crl.test/mixed-rfc822
email.0 = status@ca.test
EOF

# CA-flagged TLS leaves against onlyContainsUserCerts / onlyContainsCACerts CRLs.
issue_custom ca-leaf-user-crl <<'EOF'
basicConstraints = critical, CA:TRUE
extendedKeyUsage = serverAuth
crlDistributionPoints = URI:http://crl.test/idp-clean
EOF
for leaf in ca-leaf-ca-crl-clean ca-leaf-ca-crl-revoked; do
  issue_custom "$leaf" <<'EOF'
basicConstraints = critical, CA:TRUE
extendedKeyUsage = serverAuth
crlDistributionPoints = URI:http://crl.test/idp-ca-only
EOF
  [ "$leaf" != ca-leaf-ca-crl-revoked ] || ca_leaf_revoked_serial=$(printf '%X' "$serial")
done

# CA-flagged TLS leaves with AIA OCSP.
for leaf in ca-leaf-ocsp-good ca-leaf-ocsp-revoked ca-leaf-ocsp-corrupt; do
  issue_custom "$leaf" <<EOF
basicConstraints = critical, CA:TRUE
extendedKeyUsage = serverAuth
authorityInfoAccess = OCSP;URI:http://crl.test/$leaf
EOF
  case "$leaf" in
    ca-leaf-ocsp-good) ca_leaf_ocsp_good_serial=$(printf '%X' "$serial") ;;
    ca-leaf-ocsp-revoked) ca_leaf_ocsp_revoked_serial=$(printf '%X' "$serial") ;;
  esac
done

# Equivalent-DN OCSP issuer pair (PrintableString "Equiv CA" vs UTF8String "equiv  ca").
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

# Entry-extension, reason-restricted, and no-rev-info leaves.
issue_custom entry-crit <<'EOF'
extendedKeyUsage = serverAuth
crlDistributionPoints = URI:http://crl.test/entry-crit
EOF
issue_custom reasons-dp <<'EOF'
extendedKeyUsage = serverAuth
crlDistributionPoints = reasons_dp_sect
[reasons_dp_sect]
fullname = URI:http://crl.test/clean
reasons = keyCompromise
EOF
issue_custom no-rev-info <<'EOF'
extendedKeyUsage = serverAuth
EOF

# OCSP-only leaves.
for leaf in ocsp-good ocsp-revoked ocsp-stall staple-leaf; do
  issue_custom "$leaf" <<EOF
extendedKeyUsage = serverAuth
authorityInfoAccess = OCSP;URI:http://crl.test/$leaf
EOF
  case "$leaf" in
    ocsp-good) ocsp_good_serial=$(printf '%X' "$serial") ;;
    ocsp-revoked) ocsp_revoked_serial=$(printf '%X' "$serial") ;;
    staple-leaf) staple_serial=$(printf '%X' "$serial") ;;
  esac
done

# Dual-endpoint leaves (CRL returns 503, AIA OCSP is reachable or stalled).
for leaf in both-crl-fail-ocsp-good both-crl-fail-ocsp-revoked both-crl-fail-ocsp-stall; do
  ocsp_path=$leaf
  [ "$leaf" != both-crl-fail-ocsp-stall ] || ocsp_path=ocsp-stall
  issue_custom "$leaf" <<EOF
extendedKeyUsage = serverAuth
crlDistributionPoints = URI:http://crl.test/fail-503
authorityInfoAccess = OCSP;URI:http://crl.test/$ocsp_path
EOF
  case "$leaf" in
    both-crl-fail-ocsp-good) both_good_serial=$(printf '%X' "$serial") ;;
    both-crl-fail-ocsp-revoked) both_revoked_serial=$(printf '%X' "$serial") ;;
  esac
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
openssl ca -gencrl -config ca.cnf -name crl -keyfile no_crlsign_ca.key \
  -cert no_crlsign_ca.pem -out no_crlsign_ca.crl 2>/dev/null
for slug in match wrong ca_only mirror overlap_c ldap http_userinfo ftp_userinfo rfc822; do
  openssl ca -gencrl -config ca.cnf -name "crl_idp_$slug" -keyfile intermediate.key \
    -cert intermediate.pem -out "idp_$slug.crl" 2>/dev/null
done
openssl ca -gencrl -config ca.cnf -name crl_unknown_crit -keyfile intermediate.key \
  -cert intermediate.pem -out unknown_crit.crl 2>/dev/null

# DER key for synthetic CRLs constructed in Main.kt.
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

# Generate real DER OCSP staple fixtures.
gen_ocsp() {
  cert_name=$1; out_der=$2; idx_file=$3; nmin=${4:-60}
  openssl ocsp -issuer intermediate.pem -cert "$cert_name.pem" -no_nonce -reqout req.der 2>/dev/null
  openssl ocsp -index "$idx_file" -rsigner intermediate.pem -rkey intermediate.key \
    -CA intermediate.pem -reqin req.der -nmin "$nmin" -respout "$out_der" 2>/dev/null
}
gen_ocsp staple-leaf staple_good.der index.txt 60
gen_ocsp ca-leaf-ocsp-good ca_leaf_staple_good.der index.txt 60
gen_ocsp ca-leaf-ocsp-revoked ca_leaf_staple_revoked.der index.txt 60
# Revoked staple for staple-leaf using a separate index marking staple_serial revoked.
printf 'R\t491231235959Z\t240101000000Z\t%s\tunknown\t/CN=staple-leaf\n' \
  "$staple_serial" > index_staple_rev.txt
gen_ocsp staple-leaf staple_revoked.der index_staple_rev.txt 60

# Equivalent-DN OCSP staples (RFC 6960 §4.1.1 hashes leaf.issuer DER).
openssl ocsp -issuer equiv_inter.pem -cert ocsp-equiv-good.pem -no_nonce -reqout req_equiv_good.der 2>/dev/null
openssl ocsp -index equiv_index.txt -rsigner equiv_ocsp_signer.pem -rkey equiv_ocsp_signer.key \
  -CA equiv_inter_utf8.pem -reqin req_equiv_good.der -nmin 60 -respout equiv_staple_good_deleg.der 2>/dev/null
openssl ocsp -index equiv_index.txt -rsigner other_ca.pem -rkey other_ca.key \
  -CA equiv_inter_utf8.pem -reqin req_equiv_good.der -nmin 60 -respout equiv_staple_untrusted.der 2>/dev/null
openssl ocsp -issuer equiv_inter.pem -cert ocsp-equiv-revoked.pem -no_nonce -reqout req_equiv_rev.der 2>/dev/null
openssl ocsp -index equiv_index.txt -rsigner equiv_inter.pem -rkey equiv_inter.key \
  -CA equiv_inter_utf8.pem -reqin req_equiv_rev.der -nmin 60 -respout equiv_staple_rev_ca.der 2>/dev/null

stubs="$REPO_ROOT/tool/android_jvm_stubs"
src="$REPO_ROOT/android/src/main/kotlin/com/nllewellyn/nts"
kotlinc "$stubs/Log.kt" "$stubs/SystemClock.kt" "$stubs/TrustManager.kt" \
  "$stubs/StubAndroidCAStore.kt" "$REPO_ROOT/tool/revocation_harness/Main.kt" \
  "$src/RevocationCheck.kt" "$src/AndroidCertVerifier.kt" \
  -include-runtime -d check.jar
java -cp check.jar MainKt
