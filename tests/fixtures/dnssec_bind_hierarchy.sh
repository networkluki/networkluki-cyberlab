#!/usr/bin/env bash
# Build a BIND-signed test hierarchy and start an authoritative (127.0.0.1:53) and a validating
# recursive resolver (127.0.0.1:5353) trusting only the test root key.
set -euo pipefail
W="${DNSSEC_FIXTURE_DIR:?set DNSSEC_FIXTURE_DIR to an empty scratch directory}"
mkdir -p "$W"/{auth,rec,keys}; cd "$W/keys"
leaf() { printf '$TTL 300\n@ SOA ns.%s. hostmaster.%s. 1 3600 600 86400 300\n@ NS ns.%s.\nns A 127.0.0.1\n%s\n' "$1" "$1" "$1" "$2" > "db.$1"; }
sign() { # origin file nsec-args extra-args alg-args
  local origin=$1 file=$2 nsec=$3 extra=$4; shift 4
  local ksk zsk; ksk=$(dnssec-keygen -q -K . "$@" -f KSK "$origin"); zsk=$(dnssec-keygen -q -K . "$@" "$origin")
  cat "$ksk.key" "$zsk.key" >> "$file"
  dnssec-signzone -q -P -K . -o "$origin" $nsec $extra -k "$ksk" -f "$file.signed" "$file" "$zsk" >/dev/null
  echo "$ksk"; }
leaf secure.test '@ A 192.0.2.10
www A 192.0.2.11
*.wild A 192.0.2.12
@ MX 10 mail.secure.test.
mail A 192.0.2.13
@ TXT "v=spf1 -all"
_dmarc TXT "v=DMARC1; p=reject"
unsigned NS ns.unsigned.secure.test.
ns.unsigned A 127.0.0.1'
leaf unsigned.secure.test '@ A 192.0.2.14'
leaf child.p384.test '@ A 192.0.2.21'
leaf iter.test '@ A 192.0.2.80'
leaf tampered.test '@ A 192.0.2.90'
leaf p384.test '@ A 192.0.2.20
@ AAAA 2001:db8::20
*.wild A 192.0.2.22
x.ent A 192.0.2.23
child NS ns.child.p384.test.
ns.child A 127.0.0.1'
leaf rsa512.test '@ A 192.0.2.30'
leaf insecure.test '@ A 192.0.2.40'
leaf bogus.test '@ A 192.0.2.50'
leaf expired.test '@ A 192.0.2.60'
leaf legacy.test '@ A 192.0.2.70'
# Aliases, nested wildcards and a delegated _dmarc: corp and acme use NSEC, corp3 uses NSEC3, opt uses NSEC3 opt-out.
ALIASES='@ A 192.0.2.10
web A 192.0.2.11
www CNAME web
*.apps CNAME web
vpn A 192.0.2.13
old DNAME new
x.new A 192.0.2.44'
leaf corp.test "$ALIASES
@ MX 10 mail
mail A 192.0.2.12
deep CNAME www
cdn CNAME edge.vendor.test.
partner CNAME web.corp3.test.
gone CNAME missing.secure.test.
broken CNAME tampered.test.
ext DNAME vendor.test.
* CNAME landing.vendor.test.
_dmarc TXT \"v=DMARC1; p=reject\"
_dmarc.web CNAME _dmarc"
leaf corp3.test "$ALIASES
* A 192.0.2.80
*.eu A 192.0.2.81
_dmarc NS ns.vendor.test."
leaf acme.test '@ A 192.0.2.10
vpn A 192.0.2.13
* A 192.0.2.80
*.eu A 192.0.2.81
_dmarc TXT "v=DMARC1; p=reject"'
leaf dele.test '@ A 192.0.2.10
_dmarc NS ns.vendor.test.'
leaf sdele.test '@ A 192.0.2.10
_dmarc NS ns.sdele.test.'
leaf opt.test '@ A 192.0.2.10
host A 192.0.2.11
*.apps CNAME host
_dmarc NS ns.vendor.test.'
leaf vendor.test 'edge A 192.0.2.200
landing A 192.0.2.201'
for z in dele:vendor corp3:vendor opt:vendor sdele:sdele; do n=ns.${z#*:}.test.
  printf '$TTL 300\n@ SOA %s hostmaster.%s 1 3600 600 86400 300\n@ NS %s\n@ TXT "v=DMARC1; p=reject"\n' $n $n $n > "db._dmarc.${z%:*}.test"; done
sign secure.test db.secure.test "" "" -a ED25519 >/dev/null
sign p384.test db.p384.test "-3 - -H 0" "" -a ECDSAP384SHA384 >/dev/null
sign rsa512.test db.rsa512.test "" "" -a RSASHA512 -b 2048 >/dev/null
sign bogus.test db.bogus.test "" "" -a ECDSAP256SHA256 >/dev/null
sign expired.test db.expired.test "" "-s 20200101000000 -e 20200201000000" -a ECDSAP256SHA256 >/dev/null
sign legacy.test db.legacy.test "" "" -a RSASHA1 -b 2048 >/dev/null 2>&1
sign iter.test db.iter.test "-3 - -H 120" "" -a ECDSAP256SHA256 >/dev/null 2>&1
sign tampered.test db.tampered.test "" "" -a ECDSAP256SHA256 >/dev/null
sed -i 's/192\.0\.2\.90/192.0.2.99/' db.tampered.test.signed   # change signed data after signing
for z in corp acme dele _dmarc.sdele; do sign $z.test db.$z.test "" "" -a ED25519 >/dev/null; done
cat dsset-_dmarc.sdele.test. >> db.sdele.test
sign sdele.test db.sdele.test "" "" -a ED25519 >/dev/null
sign corp3.test db.corp3.test "-3 - -H 0" "" -a ECDSAP256SHA256 >/dev/null
sign opt.test db.opt.test "-3 - -A -H 0" "" -a ECDSAP256SHA256 >/dev/null
WRONG=$(dnssec-keygen -q -K . -a ECDSAP256SHA256 -f KSK bogus.test)
{ printf '$TTL 300\n@ SOA ns.test. hostmaster.test. 1 3600 600 86400 300\n@ NS ns.test.\nns A 127.0.0.1\n'
  for z in secure p384 rsa512 insecure bogus expired legacy iter tampered corp corp3 acme dele sdele opt vendor; do printf '%s NS ns.%s.test.\nns.%s A 127.0.0.1\n' $z $z $z; done
  cat dsset-secure.test. dsset-p384.test. dsset-rsa512.test. dsset-expired.test. dsset-legacy.test. dsset-iter.test. dsset-tampered.test.
  for z in corp corp3 acme dele sdele opt; do cat dsset-$z.test.; done
  dnssec-dsfromkey -2 "$WRONG.key"; } > db.test
sign test db.test "-3 - -A -H 0" "" -a ECDSAP256SHA256 >/dev/null
{ printf '$TTL 300\n@ SOA ns.root. hostmaster.root. 1 3600 600 86400 300\n@ NS ns.root.\nns.root A 127.0.0.1\ntest NS ns.test.\nns.test A 127.0.0.1\n'; cat dsset-test.; } > db.root
ROOT=$(sign . db.root "" "" -a RSASHA256 -b 2048)
dnssec-dsfromkey -2 "$ROOT.key" > "$W/root.ds"
read TAG ALG DT DIGEST < <(awk '{print $4, $5, $6, $7}' "$W/root.ds")
{ echo "options { directory \"$W/auth\"; listen-on port 53 { 127.0.0.1; }; listen-on-v6 { none; }; recursion no; pid-file \"$W/auth/named.pid\"; dnssec-validation no; session-keyfile none; };"
  echo 'controls { };'
  echo "zone \".\" { type primary; file \"$W/keys/db.root.signed\"; };"
  echo "zone \"test\" { type primary; file \"$W/keys/db.test.signed\"; };"
  for z in secure p384 rsa512 bogus expired legacy iter tampered corp corp3 acme dele sdele _dmarc.sdele opt; do echo "zone \"$z.test\" { type primary; file \"$W/keys/db.$z.test.signed\"; };"; done
  for z in insecure.test unsigned.secure.test child.p384.test vendor.test _dmarc.dele.test _dmarc.corp3.test _dmarc.opt.test; do echo "zone \"$z\" { type primary; file \"$W/keys/db.$z\"; };"; done; } > "$W/auth/named.conf"
printf '. 3600000 NS ns.root.\nns.root. 3600000 A 127.0.0.1\n' > "$W/rec/root.hints"
cat > "$W/rec/named.conf" <<EOF
options { directory "$W/rec"; listen-on port 5353 { 127.0.0.1; }; listen-on-v6 { none; }; recursion yes; allow-query { any; };
          pid-file "$W/rec/named.pid"; session-keyfile none; dnssec-validation yes; qname-minimization off; };
controls { };
trust-anchors { . static-ds $TAG $ALG $DT "$DIGEST"; };
zone "." { type hint; file "$W/rec/root.hints"; };
EOF
named -c "$W/auth/named.conf" -L "$W/auth/log" && named -c "$W/rec/named.conf" -L "$W/rec/log" 2>/dev/null
for i in $(seq 1 30); do dig +short +time=1 +tries=1 -p 5353 @127.0.0.1 secure.test A >/dev/null 2>&1 && break; sleep 0.5; done
cat "$W/root.ds"
