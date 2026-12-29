#!/usr/bin/env bash
# 대역 1개를 여러 번 캡처해 'SIB 종류가 가장 많은' 캡처를 보존한다(플래키 런이 양호본을 덮지 않도록).
# 사용: scan_best.sh <carrier> <band> <earfcn> <freq_hz> <bw> [dur] [attempts] [gain]
set -u
CARRIER="$1"; BAND="$2"; EARFCN="$3"; FREQ="$4"; BW="$5"; DUR="${6:-90}"; ATT="${7:-2}"; GAIN="${8:-}"
GARG=""; [ -n "$GAIN" ] && GARG="-g $GAIN"
HERE="$(cd "$(dirname "$0")" && pwd)"
LTES="${LTESNIFFER_DIR:-$HOME/ltesniffer}"; BIN="/opt/LTESniffer-build-dl/src/LTESniffer"
name="${CARRIER}_${BAND}_earfcn${EARFCN}"; dst="$HERE/captures/${name}.pcap"
tmpout="$HERE/.tmpout"; mkdir -p "$tmpout"

sibscore(){ # pcap 경로 → 관측 SIB 종류 수(실패 0)
  python3 "$HERE/pcap_to_sibconf.py" "$1" --carrier X --earfcn 0 --band X --bw 0 --limit 40000 --out "$tmpout" >/dev/null 2>&1 || { echo 0; return; }
  python3 -c "import json,glob,sys;fs=glob.glob('$tmpout/*.manifest.json');print(len(json.load(open(fs[0]))['sibs_observed']) if fs else 0)" 2>/dev/null || echo 0
  rm -f "$tmpout"/*.conf "$tmpout"/*.manifest.json 2>/dev/null
}

best=0
[ -f "$dst" ] && best=$(sibscore "$dst")
echo "  [$name] 시작 보존본 SIB수=$best"
for a in $(seq 1 "$ATT"); do
  rm -f "$LTES/ltesniffer_dl_mode.pcap" "$LTES/api_collector.pcap"
  docker exec -w /workspace ltesniffer bash -lc \
    "timeout -s INT -k 10 $DUR $BIN -A 1 -W 4 $GARG -f $FREQ -C -m 0 -a 'num_recv_frames=512' > /workspace/_scan.log 2>&1; true"
  src="$LTES/ltesniffer_dl_mode.pcap"; pk=0
  [ -f "$src" ] && pk=$(capinfos -c -M "$src" 2>/dev/null | awk -F': *' '/Number of packets/{gsub(/[^0-9]/,"",$2);print $2}')
  pk=${pk:-0}; sc=0
  [ "$pk" -gt 0 ] && sc=$(sibscore "$src")
  pwr=$(grep -oE "Power=-[0-9.]+ dBm" "$LTES/_scan.log" 2>/dev/null | head -1 | grep -oE "\-[0-9.]+")
  echo "  attempt $a: packets=$pk sib수=$sc power=${pwr:-NA}dBm (현재 best=$best)"
  if [ "$sc" -gt "$best" ]; then best="$sc"; cp "$src" "$dst"; echo "    → 보존본 교체(SIB수 $sc)"; fi
  [ "$best" -ge 4 ] && break
done
printf "%s\t%s\t%s\t%s\t%s\tsib수=%s\t%s\n" "$CARRIER" "$BAND" "$EARFCN" "$FREQ" "$BW" "$best" "${pwr:-NA}"
rmdir "$tmpout" 2>/dev/null || true
