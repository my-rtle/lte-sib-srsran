#!/usr/bin/env bash
# 통신 3사 12개 LTE 대역 전수 스캔. 결과는 captures/scan_results.tsv 에 누적.
# 대역표 출처: Google Sheet "통신 3사 LTE EARFCN 정리" (DL 중심주파수, MHz).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
RES="$HERE/captures/scan_results.tsv"
printf "carrier\tband\tearfcn\tfreq_hz\tbw\tpackets\tstatus\tpower_dBm\n" > "$RES"

# carrier band earfcn freq_hz bw
BANDS=(
  "SKT B1 275  2137500000 15"
  "SKT B3 1350 1820000000 20"
  "SKT B5 2500 879000000  10"
  "SKT B7 2850 2630000000 20"
  "SKT B7 3200 2665000000 10"
  "KT  B1 475  2157500000 15"
  "KT  B3 1550 1840000000 20"
  "KT  B3 1694 1854400000 10"
  "KT  B8 3743 954300000  10"
  "LGU B1 100  2120000000 20"
  "LGU B5 2600 889000000  10"
  "LGU B7 3050 2650000000 20"
)
for row in "${BANDS[@]}"; do
  set -- $row
  echo ">>> $1 $2 EARFCN$3 @ $4 Hz (${5}MHz)"
  bash "$HERE/scan_band.sh" "$1" "$2" "$3" "$4" "$5" 42 | tee -a "$RES"
done
echo "=== DONE. results: $RES ==="
column -t -s$'\t' "$RES"
