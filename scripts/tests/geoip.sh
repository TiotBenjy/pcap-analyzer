#!/usr/bin/env bash
# Tests for scripts/lib/geoip.sh: build_epoch read from the metadata of a MaxMind DB (encodings
# written by the DB-IP files and the other unsigned integer widths), month record written next to
# the database in the format read by the API (netsift-api-online/src/geoip/freshness.rs), refusals.
#
#   bash scripts/tests/geoip.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/lib/geoip.sh
source "$ROOT/scripts/lib/geoip.sh"
set +e

pass=0
failures=0
check() { # <description> <command...>
  local desc="$1"; shift
  if "$@"; then pass=$((pass + 1)); else failures=$((failures + 1)); echo "FAIL: $desc" >&2; fi
}
not() { ! "$@"; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# A file ending like a MaxMind DB: data, the metadata marker, then a map whose "build_epoch" value
# is the encoded integer given in hexadecimal escapes (control byte(s) then big-endian bytes).
mmdb() { # <file> <value escapes>
  # shellcheck disable=SC2059 # the escapes of the value are meant to be interpreted
  printf 'data section\x00\x01\xab\xcd\xefMaxMind.com\xe9\x5bbinary_format_major_version\xa1\x02\x4bbuild_epoch'"$2"'\x4ddatabase_type\x52DBIP-Country-Lite' > "$1"
}

# DB-IP file of November 2026: uint64 (extended type) on 4 bytes, as in the published files.
mmdb "$TMP/u64.mmdb" '\x04\x02\x6a\xe6\xa8\x4b'
check "uint64 on 4 bytes" test "$(mmdb_build_epoch "$TMP/u64.mmdb")" = 1793501259
mmdb "$TMP/u64-8.mmdb" '\x08\x02\x00\x00\x00\x00\x6a\xe6\xa8\x4b'
check "uint64 on 8 bytes" test "$(mmdb_build_epoch "$TMP/u64-8.mmdb")" = 1793501259
mmdb "$TMP/u32.mmdb" '\xc4\x6a\xe6\xa8\x4b'
check "uint32" test "$(mmdb_build_epoch "$TMP/u32.mmdb")" = 1793501259
mmdb "$TMP/u16.mmdb" '\xa2\x01\x00'
check "uint16" test "$(mmdb_build_epoch "$TMP/u16.mmdb")" = 256
mmdb "$TMP/zero.mmdb" '\xc0'
check "uint32 of 0 bytes is 0" test "$(mmdb_build_epoch "$TMP/zero.mmdb")" = 0

mmdb "$TMP/string.mmdb" '\x44abcd'
check "a string value is refused" not mmdb_build_epoch "$TMP/string.mmdb"
mmdb "$TMP/u128.mmdb" '\x04\x03\x00\x00\x00\x01'
check "uint128 is refused" not mmdb_build_epoch "$TMP/u128.mmdb"
mmdb "$TMP/long.mmdb" '\x09\x02\x00\x00\x00\x00\x00\x00\x00\x00\x01'
check "more than 8 bytes is refused" not mmdb_build_epoch "$TMP/long.mmdb"
printf 'data\x4bbuild_epoch\x04\x02\x6a' > "$TMP/cut.mmdb"
check "a value cut by the end of the file is refused" not mmdb_build_epoch "$TMP/cut.mmdb"
printf 'no metadata here' > "$TMP/none.mmdb"
check "no build_epoch" not mmdb_build_epoch "$TMP/none.mmdb"
check "missing file" not mmdb_build_epoch "$TMP/missing.mmdb"
# The last key of the file is the metadata one (a country name could contain the text).
printf 'build_epoch in the data\x00' > "$TMP/twice.mmdb"
cat "$TMP/u64.mmdb" >> "$TMP/twice.mmdb"
check "the last build_epoch is read" test "$(mmdb_build_epoch "$TMP/twice.mmdb")" = 1793501259

cp "$TMP/u64.mmdb" "$TMP/dbip-country-lite.mmdb"
check "record written" geoip_write_month "$TMP/dbip-country-lite.mmdb" 2026-11
check "record next to the database, read by the API" test "$(cat "$TMP/dbip-country-lite.month")" \
  = '{"month":"2026-11","build_epoch":1793501259}'
check "no temporary file left" test ! -e "$TMP/dbip-country-lite.month.tmp"
check "invalid month refused" not geoip_write_month "$TMP/dbip-country-lite.mmdb" 2026-13
check "a refused month removes the old record" test ! -e "$TMP/dbip-country-lite.month"
geoip_write_month "$TMP/dbip-country-lite.mmdb" 2026-11
cp "$TMP/none.mmdb" "$TMP/dbip-country-lite.mmdb"
check "unreadable build_epoch refused" not geoip_write_month "$TMP/dbip-country-lite.mmdb" 2026-12
check "and the record of the previous file removed" test ! -e "$TMP/dbip-country-lite.month"

echo "geoip tests: $pass passed, $failures failed"
[[ "$failures" -eq 0 ]]
