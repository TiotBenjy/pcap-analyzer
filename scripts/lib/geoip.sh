#!/usr/bin/env bash
# Shared by the GeoIP downloads (scripts/ci/geoip.sh, scripts/ct/geoip.sh) and their tests: month
# record of a DB-IP database, read by the API (netsift-api-online/src/geoip/freshness.rs, ADR-026).
# A file published for a month may have been built on the last day of the previous one: the record
# keeps the DB-IP month of the download, tied to the `build_epoch` of that file (a record next to
# another file is ignored). Sourced; portable bash, grep, od, tr (Linux, macOS, Git Bash).

# mmdb_build_epoch FILE : `build_epoch` of the MaxMind DB metadata of FILE (the last
# "build_epoch" key of the file, then an unsigned integer of 1 to 8 bytes: uint16, uint32 or
# uint64), on stdout; fails if absent or encoded otherwise.
mmdb_build_epoch() {
  local file="$1" off bytes control type size ext i value=0
  off="$(LC_ALL=C grep -obaF build_epoch "$file" 2>/dev/null | tail -1 | cut -d: -f1)"
  [[ -n "$off" ]] || return 1
  # Key "build_epoch": control byte 0x4b (UTF-8 string of 11 bytes) just before; value after.
  read -r -a bytes <<< "$(od -An -tu1 -v -j "$((off - 1))" -N 22 "$file" | tr -s ' \n' '  ')"
  [[ "${#bytes[@]}" -ge 14 && "${bytes[0]}" == 75 ]] || return 1
  control="${bytes[12]}"
  type=$((control >> 5))
  size=$((control & 31))
  i=13
  if [[ "$type" == 0 ]]; then
    # Extended type: the next byte is the type minus 7 (uint64: 9, uint128: 10).
    ext="${bytes[13]}"
    type=$((ext + 7))
    i=14
  fi
  # uint16 (5), uint32 (6) or uint64 (9), at most 8 bytes: fits a bash integer.
  [[ "$type" == 5 || "$type" == 6 || "$type" == 9 ]] || return 1
  (( size <= 8 && i + size <= ${#bytes[@]} )) || return 1
  local end=$((i + size))
  for (( ; i < end; i++ )); do
    value=$(( (value << 8) | bytes[i] ))
  done
  (( value >= 0 )) || return 1
  echo "$value"
}

# geoip_write_month FILE YYYY-MM : writes the month record of FILE next to it
# (`<name>.month`, JSON `{"month":"YYYY-MM","build_epoch":N}`) through a temporary file then a
# rename; fails if the build_epoch of FILE cannot be read (no record written then, an old one
# removed: it would not match the new file anyway).
geoip_write_month() {
  local file="$1" month="$2" record epoch
  record="${file%.mmdb}.month"
  if ! [[ "$month" =~ ^[0-9]{4}-(0[1-9]|1[0-2])$ ]] || ! epoch="$(mmdb_build_epoch "$file")"; then
    rm -f "$record"
    return 1
  fi
  printf '{"month":"%s","build_epoch":%s}\n' "$month" "$epoch" > "$record.tmp"
  mv -f "$record.tmp" "$record"
}
