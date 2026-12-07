#!/bin/sh
# gen_cert448_vectors.sh - prints cpp/test/cert448_vectors.inc, the C++ test
# vectors of test_cert448.cpp (cpl::cert448) and test_config448.cpp
# (cpl::config448), to stdout.  OpenSSL 3.4+ command line only (plan07 D9).
#
# Usage, from the cpl checkout (Git Bash on Windows works):
#
#    sh cpp/test/gen_cert448_vectors.sh > cpp/test/cert448_vectors.inc
#
# Every value is deterministic: each Ed448 key is SHAKE256(SHA-256(label))
# with label "cpl-cert-vectors/ed448/<name>", every certificate has a fixed
# serial number and a fixed validity window.  kFixedNow is the verification
# time of the tests (2027-01-15T08:00:00Z).  The certificates that a command
# line cannot express (the DER-surgery counter-examples) are built by
# cert_test_util.hpp at run time instead of living here.
#
# The script checks its own output with OpenSSL (chain verification, csr
# verification, token signatures) and exits with status 1 - printing nothing -
# when a check fails.

set -eu

cd "$(dirname "$0")"
WORK=$(mktemp -d)
# A failing rm must not turn a successful run into status 1: a leftover
# temp directory is easier to live with than a wrong verdict.
trap 'rm -rf "$WORK" || true' EXIT INT TERM
cd "$WORK"

# Git Bash rewrites -subj "/CN=..." into Windows paths; keep OpenSSL's own
# view of the arguments and use relative paths only (plan07 9.7).
MSYS_NO_PATHCONV=1
MSYS2_ARG_CONV_EXCL='*'
export MSYS_NO_PATHCONV MSYS2_ARG_CONV_EXCL

OPENSSL=${OPENSSL:-openssl}

die() {
    echo "gen_cert448_vectors.sh: $*" >&2
    exit 1
}

# ---------------------------------------------------------------- helpers --

b64url() { # file -> base64url without padding on stdout
    "$OPENSSL" base64 -A -in "$1" | tr '+/' '-_' | tr -d '='
}

b64url_text() { # string -> base64url without padding on stdout
    printf '%s' "$1" > b64url.tmp
    b64url b64url.tmp
}

emit_section() {
    printf '\n// -----------------------------------------------------------------------------\n'
    printf '// %s\n' "$1"
    printf '// -----------------------------------------------------------------------------\n\n'
}

emit_int() { # name comment value
    printf '// %s\n' "$2"
    printf 'static const int64_t %s = %s;\n\n' "$1" "$3"
}

emit_bytes() { # name comment file [fixed-size]
    printf '// %s\n' "$2"
    if [ "$#" -ge 4 ]; then
        printf 'static const uint8_t %s[%s] = {\n' "$1" "$4"
    else
        printf 'static const uint8_t %s[] = {\n' "$1"
    fi
    od -An -v -tx1 "$3" | tr -d ' \n' | awk '{
        n = length($0) / 2
        for (i = 0; i < n; i++) {
            if (i % 12 == 0) printf "    "
            printf "0x%s", toupper(substr($0, 2 * i + 1, 2))
            if (i + 1 < n) printf "%s", (i % 12 == 11 ? ",\n" : ", ")
            else printf ",\n"
        }
    }'
    printf '};\n\n'
}

emit_string() { # name comment file
    # wrap the raw text in 80 column lines first, then escape each line:
    # folding after escaping could split a backslash from its quote
    printf '// %s\n' "$2"
    printf 'static const char %s[] =\n' "$1"
    fold -w 80 "$3" | awk '
        {
            line = $0
            gsub(/\\/, "\\\\", line)
            gsub(/"/, "\\\"", line)
            row[NR] = line
        }
        END {
            for (i = 1; i <= NR; i++)
                printf "    \"%s\"%s\n", row[i], (i < NR ? "" : ";")
        }'
    printf '\n'
}

key448() { # label prefix: seed -> 57 byte sk -> pem -> raw pub
    printf '%s' "cpl-cert-vectors/ed448/$1" | "$OPENSSL" dgst -sha256 -binary -out "$2.seed"
    "$OPENSSL" dgst -shake256 -xoflen 57 -binary -out "$2.sk" "$2.seed"
    printf '\x30\x47\x02\x01\x00\x30\x05\x06\x03\x2B\x65\x71\x04\x3B\x04\x39' > "$2.pkcs8"
    cat "$2.sk" >> "$2.pkcs8"
    "$OPENSSL" pkey -inform DER -in "$2.pkcs8" -out "$2.pem" 2>/dev/null
    "$OPENSSL" pkey -in "$2.pem" -pubout -outform DER -out "$2.spki" 2>/dev/null
    tail -c 57 "$2.spki" > "$2.pub"
}

key25519() { # label prefix: an Ed25519 key for the cross-algorithm vector
    printf '%s' "cpl-cert-vectors/ed448/$1" | "$OPENSSL" dgst -sha256 -binary -out "$2.seed"
    printf '\x30\x2E\x02\x01\x00\x30\x05\x06\x03\x2B\x65\x70\x04\x22\x04\x20' > "$2.pkcs8"
    cat "$2.seed" >> "$2.pkcs8"
    "$OPENSSL" pkey -inform DER -in "$2.pkcs8" -out "$2.pem" 2>/dev/null
}

# -not_before/-not_after need OpenSSL 3.4 or newer; the checks ask for the
# options this script uses, so a newer major that still has them works too.
"$OPENSSL" x509 -help 2>&1 | grep -q -- '-not_before' \
    || die 'this OpenSSL has no x509 -not_before (3.4+ required)'
"$OPENSSL" dgst -help 2>&1 | grep -q -- '-xoflen' \
    || die 'this OpenSSL has no dgst -xoflen for SHAKE256'

# ------------------------------------------------------------------ keys --
key448 root root
key448 other-root otherroot
key448 intermediate inter
key448 expired-intermediate expired
key448 not-yet-valid-intermediate notyet
key448 forged-intermediate forged
key448 generalized-time-intermediate generalized
key448 stranger stranger
key25519 ed25519-cross cross

# ----------------------------------------------------------- certificates --
# Roots are self-signed; intermediates go through a CSR so the SPKI and the
# signature come from OpenSSL's own Ed448 encoder.
printf 'basicConstraints=critical,CA:TRUE\n' > ca.ext

root_cert() { # prefix cn serial from to
    "$OPENSSL" req -new -x509 -key "$1.pem" -subj "/CN=$2" \
        -set_serial "$3" -not_before "$4" -not_after "$5" \
        -days 4000 -out "$1.crt" 2>/dev/null
}

sign_cert() { # key signer-cert signer-key prefix serial cn from to
    "$OPENSSL" req -new -key "$1.pem" -subj "/CN=$6" -out "$4.csr" 2>/dev/null
    "$OPENSSL" x509 -req -in "$4.csr" -CA "$2.crt" -CAkey "$3.pem" \
        -set_serial "$5" -not_before "$7" -not_after "$8" -days 4000 \
        -extfile ca.ext -out "$4.crt" 2>/dev/null
}

root_cert root cpl-test-root 0x0100 260101000000Z 320101000000Z
root_cert otherroot cpl-test-other-root 0x0101 260101000000Z 320101000000Z
sign_cert inter root root valid 0x1000 cpl-test-valid-intermediate 260601000000Z 280601000000Z
sign_cert expired root root expired 0x1001 cpl-test-expired-intermediate 200101000000Z 210101000000Z
sign_cert notyet root root notyet 0x1002 cpl-test-not-yet-valid-intermediate 270201000000Z 280601000000Z
sign_cert forged otherroot otherroot forged 0x1003 cpl-test-forged-intermediate 260601000000Z 280601000000Z
sign_cert generalized root root generalized 0x1004 cpl-test-generalized-time-intermediate 20490601000000Z 20550601000000Z
# kEcdsaCert (the name mirrors the Ed25519 vectors): an Ed25519 public key
# signed by the Ed448 root.
"$OPENSSL" req -new -key cross.pem -subj "/CN=cpl-test-ecdsa-end-entity" -out cross.csr 2>/dev/null
"$OPENSSL" x509 -req -in cross.csr -CA root.crt -CAkey root.pem \
    -set_serial 0x1005 -not_before 260601000000Z -not_after 280601000000Z -days 4000 \
    -out ecdsa.crt 2>/dev/null
# kValidCsr: a fresh request of the intermediate key, in the DER form the
# vectors carry.
"$OPENSSL" req -new -key inter.pem -subj "/CN=cpl-test-device" \
    -outform DER -out valid.csr 2>/dev/null

for f in root otherroot valid expired notyet forged generalized ecdsa; do
    "$OPENSSL" x509 -in "$f.crt" -outform DER -out "$f.der" 2>/dev/null
done

# ------------------------------------------------------------- self-checks --
"$OPENSSL" verify -no_check_time -CAfile root.crt valid.crt >/dev/null 2>&1 \
    || die 'the valid intermediate does not verify under the root'
"$OPENSSL" verify -no_check_time -CAfile root.crt expired.crt >/dev/null 2>&1 \
    || die 'the expired intermediate does not verify under the root'
"$OPENSSL" verify -no_check_time -CAfile root.crt notyet.crt >/dev/null 2>&1 \
    || die 'the not yet valid intermediate does not verify under the root'
"$OPENSSL" verify -no_check_time -CAfile otherroot.crt forged.crt >/dev/null 2>&1 \
    || die 'the forged intermediate does not verify under the other root'
if "$OPENSSL" verify -no_check_time -CAfile root.crt forged.crt >/dev/null 2>&1; then
    die 'the forged intermediate verifies under the wrong root'
fi
"$OPENSSL" verify -no_check_time -CAfile root.crt generalized.crt >/dev/null 2>&1 \
    || die 'the generalized-time intermediate does not verify under the root'
"$OPENSSL" verify -no_check_time -CAfile root.crt ecdsa.crt >/dev/null 2>&1 \
    || die 'the cross-algorithm certificate does not verify under the root'
"$OPENSSL" req -verify -in valid.csr -inform DER -noout >/dev/null 2>&1 \
    || die 'the certificate request does not verify'

# ------------------------------------------------------------------ tokens --
# The payloads are byte-identical to the JSON of the Ed25519 vectors (Go
# marshals map keys in alphabetical order).
PAYLOAD_OK='{"config":{"detect":true,"heartbeat_interval":1800,"illegal_adapter_keywords":["vpn","tap"],"server":"udp://192.0.2.10:53"},"exp":1800604800,"group":"default","iat":1799996400,"serial":42}'
PAYLOAD_EXP='{"config":{"detect":true,"heartbeat_interval":1800,"illegal_adapter_keywords":["vpn","tap"],"server":"udp://192.0.2.10:53"},"exp":1799999999,"group":"default","iat":1799996400,"serial":42}'
PAYLOAD_NYV='{"config":{"detect":true,"heartbeat_interval":1800,"illegal_adapter_keywords":["vpn","tap"],"server":"udp://192.0.2.10:53"},"exp":1800604800,"group":"default","iat":1800086401,"serial":42}'
PAYLOAD_NOCFG='{"exp":1800604800,"group":"default","iat":1799996400,"serial":42}'
PAYLOAD_EXTRA='{"config":{"detect":true,"heartbeat_interval":1800,"illegal_adapter_keywords":["vpn","tap"],"server":"udp://192.0.2.10:53"},"exp":1800604800,"group":"default","iat":1799996400,"nested":{"list":[1,"two",false]},"serial":42,"to":"00"}'
TAMPERED=$(printf '%s' "$PAYLOAD_OK" | sed 's/"serial":42/"serial":43/')

hdr() { # alg x5c items... -> header json; every non-empty x5c argument
        # becomes one element of the array, no argument means no x5c
    alg=$1
    shift
    x5c=''
    for item in "$@"; do
        [ -n "$item" ] || continue
        x5c="$x5c\"$item\","
    done
    if [ -z "$x5c" ]; then
        printf '{"alg":"%s","typ":"JWT"}' "$alg"
        return
    fi
    x5c=${x5c%,}
    printf '{"alg":"%s","kid":"ifw-config-ca-1","typ":"JWT","x5c":[%s]}' "$alg" "$x5c"
}

make_jwt() { # out-file header-json payload-text signer-prefix
    printf '%s' "$2" > jwt.header
    printf '%s' "$3" > jwt.payload
    b64url jwt.header > jwt.hdr64
    b64url jwt.payload > jwt.pay64
    cat jwt.hdr64 > jwt.input
    printf '.' >> jwt.input
    cat jwt.pay64 >> jwt.input
    "$OPENSSL" pkeyutl -sign -inkey "$4.pem" -rawin -in jwt.input -out jwt.sig 2>/dev/null
    cat jwt.input > "$1"
    printf '.' >> "$1"
    b64url jwt.sig >> "$1"
}

x5c_of() {
    b64url "$1.der"
}

VALID_X5C=$(x5c_of valid)
EXPIRED_X5C=$(x5c_of expired)
NOTYET_X5C=$(x5c_of notyet)
FORGED_X5C=$(x5c_of forged)
ECDSA_X5C=$(x5c_of ecdsa)

make_jwt jwtValid.jwt "$(hdr Ed448 "$VALID_X5C")" "$PAYLOAD_OK" inter
make_jwt jwtEdDsa.jwt "$(hdr EdDSA "$VALID_X5C")" "$PAYLOAD_OK" inter
make_jwt jwtEd25519.jwt "$(hdr Ed25519 "$VALID_X5C")" "$PAYLOAD_OK" inter
make_jwt jwtExpired.jwt "$(hdr Ed448 "$VALID_X5C")" "$PAYLOAD_EXP" inter
make_jwt jwtNotYetValid.jwt "$(hdr Ed448 "$VALID_X5C")" "$PAYLOAD_NYV" inter
# tampered: the serial becomes 43 in the payload, the valid signature is kept
TAMPERED_PAY64=$(b64url_text "$TAMPERED")
VALID_HDR64=$(cut -d. -f1 jwtValid.jwt)
VALID_SIG64=$(cut -d. -f3 jwtValid.jwt)
printf '%s.%s.%s' "$VALID_HDR64" "$TAMPERED_PAY64" "$VALID_SIG64" > jwtTampered.jwt
make_jwt jwtTwoCerts.jwt "$(hdr Ed448 "$VALID_X5C" "$EXPIRED_X5C")" "$PAYLOAD_OK" inter
make_jwt jwtHs256.jwt "$(hdr HS256 "$VALID_X5C")" "$PAYLOAD_OK" inter
make_jwt jwtNoX5c.jwt "$(hdr Ed448 '')" "$PAYLOAD_OK" inter
make_jwt jwtNoConfig.jwt "$(hdr Ed448 "$VALID_X5C")" "$PAYLOAD_NOCFG" inter
make_jwt jwtExtra.jwt "{\"alg\":\"Ed448\",\"jwk\":{\"kty\":\"OKP\"},\"kid\":\"ifw-config-ca-1\",\"typ\":\"JWT\",\"x5c\":[\"$VALID_X5C\"]}" "$PAYLOAD_EXTRA" inter
cp jwtValid.jwt jwtFourSegments.jwt
printf '.AAAA' >> jwtFourSegments.jwt
make_jwt jwtWrongKey.jwt "$(hdr Ed448 "$VALID_X5C")" "$PAYLOAD_OK" stranger
make_jwt jwtExpiredCert.jwt "$(hdr Ed448 "$EXPIRED_X5C")" "$PAYLOAD_OK" expired
make_jwt jwtNotYetValidCert.jwt "$(hdr Ed448 "$NOTYET_X5C")" "$PAYLOAD_OK" notyet
make_jwt jwtForgedCert.jwt "$(hdr Ed448 "$FORGED_X5C")" "$PAYLOAD_OK" forged
make_jwt jwtEcdsaCert.jwt "$(hdr Ed448 "$ECDSA_X5C")" "$PAYLOAD_OK" inter

# token self-checks: the valid token verifies, the tampered one does not
"$OPENSSL" pkey -in inter.pem -pubout -out inter.pub.pem 2>/dev/null
"$OPENSSL" pkeyutl -verify -pubin -inkey inter.pub.pem -rawin -in jwt.input -sigfile jwt.sig \
    >/dev/null 2>&1 || die 'the valid token does not verify with the leaf key'
printf '%s' "$VALID_HDR64.$TAMPERED_PAY64" > tampered.input
printf '%s' "$VALID_SIG64" | tr '_-' '/+' > tampered.sig.b64
printf '==' >> tampered.sig.b64
"$OPENSSL" base64 -d -A -in tampered.sig.b64 -out tampered.sig 2>/dev/null
if "$OPENSSL" pkeyutl -verify -pubin -inkey inter.pub.pem -rawin -in tampered.input \
        -sigfile tampered.sig >/dev/null 2>&1; then
    die 'the tampered token still verifies'
fi

# ------------------------------------------------------------------- emit --
{
cat <<'HEADER'
// Generated by cpp/test/gen_cert448_vectors.sh - do not edit.
//
// Test vectors for cpp/test/test_cert448.cpp (cpl::cert448) and
// test_config448.cpp (cpl::config448). Include the file inside an anonymous
// namespace.
//
// Every Ed448 key is SHAKE256(SHA-256("cpl-cert-vectors/ed448/<label>")), every
// certificate has a fixed serial number and a fixed validity window. kFixedNow
// is the time at which the tests verify the vectors (2027-01-15T08:00:00Z).
// The certificates that need DER surgery (kOuterAlgMismatchCert & co.) are
// built by cert_test_util.hpp at run time, not by this file.
//
// k<Name>CertJwt is a token whose x5c carries k<Name>Cert. Unless its comment
// says otherwise, a token is signed by the key of the certificate it carries,
// so it violates the rule that its comment names and no other rule.
HEADER

emit_section 'Time and payload of the valid token'
emit_int kFixedNow 'Fixed verification time, 2027-01-15T08:00:00Z. Every window that has to pass R5 contains it.' 1800000000
emit_int kValidSerial 'serial of kValidJwt.' 42
emit_int kValidIat 'iat of kValidJwt: one hour before kFixedNow.' 1799996400
emit_int kValidExp 'exp of kValidJwt: seven days after kFixedNow.' 1800604800
printf '%s' "$PAYLOAD_OK" > vp.json
emit_string kValidPayloadJson 'Decoded payload of kValidJwt (identical to the Ed25519 vectors).' vp.json

emit_section 'Keys'
emit_bytes kRootPublicKey 'Root public key: the trust anchor that the agent embeds.' root.pub 57
emit_bytes kOtherRootPublicKey 'Public key of another root: kForgedCert chains to it, no valid vector does.' otherroot.pub 57
emit_bytes kValidCertPublicKey 'Public key of kValidCert: the key that signs every well-formed token that carries it.' inter.pub 57
emit_bytes kValidCertSecretKey 'The 57 byte secret key of kValidCert (what its PKCS#8 stores).' inter.sk 57
emit_bytes kValidCertPrivateKey 'The 73 byte PKCS#8 DER of the key of kValidCert (kValidCertSecretKey inside).' inter.pkcs8 73

emit_section 'Certificates'
emit_bytes kValidCert 'Valid intermediate: an Ed448 CA signed by the root, valid from 2026-06-01 to 2028-06-01.' valid.der
emit_int kValidCertNotBefore 'notBefore of kValidCert (2026-06-01T00:00:00Z), Unix seconds.' 1780272000
emit_int kValidCertNotAfter 'notAfter of kValidCert (2028-06-01T00:00:00Z), Unix seconds.' 1843430400
emit_bytes kExpiredCert 'Expired intermediate: signed by the root, valid from 2020-01-01 to 2021-01-01.' expired.der
emit_int kExpiredCertNotBefore 'notBefore of kExpiredCert (2020-01-01T00:00:00Z), Unix seconds.' 1577836800
emit_int kExpiredCertNotAfter 'notAfter of kExpiredCert (2021-01-01T00:00:00Z), Unix seconds.' 1609459200
emit_bytes kNotYetValidCert 'Intermediate whose window starts more than one day after kFixedNow: 2027-02-01 to 2028-06-01.' notyet.der
emit_int kNotYetValidCertNotBefore 'notBefore of kNotYetValidCert (2027-02-01T00:00:00Z), Unix seconds.' 1801440000
emit_int kNotYetValidCertNotAfter 'notAfter of kNotYetValidCert (2028-06-01T00:00:00Z), Unix seconds.' 1843430400
emit_bytes kForgedCert 'Intermediate with the window of kValidCert, signed by the other root instead of kRootPublicKey. Fails R4.' forged.der
emit_bytes kEcdsaCert 'Certificate with an Ed25519 public key, signed by the Ed448 root. Its signature algorithm is Ed448, its key is not. Fails R3 (the name mirrors the Ed25519 vectors).' ecdsa.der
emit_bytes kGeneralizedTimeCert 'Intermediate whose window ends in 2055, so OpenSSL writes GeneralizedTime instead of UTCTime: 2049-06-01 to 2055-06-01. Parses like kValidCert.' generalized.der
emit_int kGeneralizedTimeCertNotBefore 'notBefore of kGeneralizedTimeCert (2049-06-01T00:00:00Z), Unix seconds.' 2506118400
emit_int kGeneralizedTimeCertNotAfter 'notAfter of kGeneralizedTimeCert (2055-06-01T00:00:00Z), Unix seconds.' 2695420800
emit_bytes kValidCsr 'A certificate request of the key of kValidCert, subject CN=cpl-test-device (PKCS#10, Ed448).' valid.csr

emit_section 'Tokens'
emit_string kValidJwt 'Valid token: signed by the key of kValidCert, issued one hour before kFixedNow and valid for seven days. Passes every rule.' jwtValid.jwt
emit_string kEdDsaJwt 'Valid token like kValidJwt but the header alg is "EdDSA" (the RFC 8037 name): config448 accepts both names. Passes every rule.' jwtEdDsa.jwt
emit_string kEd25519AlgJwt 'Token whose header alg is "Ed25519". Fails R1.' jwtEd25519.jwt
emit_string kExpiredJwt 'Expired token: exp is one second before kFixedNow. Fails R8.' jwtExpired.jwt
emit_string kNotYetValidJwt 'Token from the future: iat is one day and one second after kFixedNow. Fails R8.' jwtNotYetValid.jwt
emit_string kTamperedJwt 'Tampered token: the serial of the payload becomes 43 and the signature is kept. Fails R6.' jwtTampered.jwt
emit_string kTwoCertsJwt 'Token with two certificates in x5c. Fails R1.' jwtTwoCerts.jwt
emit_string kHs256Jwt 'Token whose header says alg HS256. Fails R1.' jwtHs256.jwt
emit_string kNoX5cJwt 'Token whose header has no x5c. Fails R1.' jwtNoX5c.jwt
emit_string kNoConfigJwt 'Token whose payload has no config. Fails R1.' jwtNoConfig.jwt
emit_string kExtraMembersJwt 'Valid token with members that the rules do not mention (jwk in the header, to and nested in the payload). Unknown members are ignored. Passes every rule.' jwtExtra.jwt
emit_string kFourSegmentsJwt 'Valid token with a fourth segment appended. Fails R1.' jwtFourSegments.jwt
emit_string kWrongKeyJwt 'Token signed by a key that is not the key of its certificate. Fails R6.' jwtWrongKey.jwt
emit_string kExpiredCertJwt 'Token signed by the key of kExpiredCert. Fails R5, passes with SkipTime.' jwtExpiredCert.jwt
emit_string kNotYetValidCertJwt 'Token signed by the key of kNotYetValidCert. Fails R5, passes with SkipTime.' jwtNotYetValidCert.jwt
emit_string kForgedCertJwt 'Token signed by the key of kForgedCert. Fails R4.' jwtForgedCert.jwt
emit_string kEcdsaCertJwt 'Token whose certificate carries an Ed25519 key. Fails R3.' jwtEcdsaCert.jwt
}
