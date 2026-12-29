#!/usr/bin/env bash
# 상용망 다운링크 1개 대역을 LTESniffer(docker, 수신 전용)로 캡처한다.
# 수신 전용이라 RF 송출 없음 → 무인 TX 안전장치 대상 아님. 각 캡처는 시간 제한(timeout)으로 종료.
#
# 사용: scan_band.sh <carrier> <band> <earfcn> <freq_hz> <bw_mhz> [dur_sec] [gain]
# 결과 pcap: captures/<carrier>_<band>_earfcn<earfcn>.pcap  (0패킷이면 남기지 않고 '미수신' 처리)
set -u
CARRIER="$1"; BAND="$2"; EARFCN="$3"; FREQ="$4"; BW="$5"; DUR="${6:-40}"; GAIN="${7:-}"
LTES_DIR="${LTESNIFFER_DIR:-$HOME/ltesniffer}"
OUT_DIR="$(cd "$(dirname "$0")" && pwd)/captures"
BIN="/opt/LTESniffer-build-dl/src/LTESniffer"
mkdir -p "$OUT_DIR"
GARG=""; [ -n "$GAIN" ] && GARG="-g $GAIN"
name="${CARRIER}_${BAND}_earfcn${EARFCN}"
dst="$OUT_DIR/${name}.pcap"

best=0
# 성공 캡처만 dst 로 복사한다. 0패킷이어도 기존 dst(사람이 둔 캡처 포함)는 절대 건드리지 않는다.
for attempt in 1 2; do
  rm -f "$LTES_DIR/ltesniffer_dl_mode.pcap" "$LTES_DIR/api_collector.pcap"
  docker exec -w /workspace ltesniffer bash -lc \
    "timeout -s INT -k 10 $DUR $BIN -A 1 -W 4 $GARG -f $FREQ -C -m 0 -a 'num_recv_frames=512' > /workspace/_scan.log 2>&1; true"
  src="$LTES_DIR/ltesniffer_dl_mode.pcap"
  pk=0
  [ -f "$src" ] && pk=$(capinfos -c -M "$src" 2>/dev/null | awk -F': *' '/Number of packets/{gsub(/[^0-9]/,"",$2);print $2}')
  pk=${pk:-0}
  pwr=$(grep -oE "Power=-[0-9.]+ dBm" "$LTES_DIR/_scan.log" 2>/dev/null | head -1 | grep -oE "\-[0-9.]+")
  pci=$(grep -oE "\*Found Cell_id: *[0-9]+" "$LTES_DIR/_scan.log" 2>/dev/null | head -1 | grep -oE "[0-9]+")
  echo "  attempt $attempt: packets=$pk power=${pwr:-NA}dBm pci=${pci:-NA}"
  if [ "$pk" -gt "$best" ]; then best=$pk; cp "$src" "$dst"; printf "%s" "${pci:-NA}" > "$dst.pci"; fi
  [ "$pk" -gt 0 ] && break
done

if [ "$best" -gt 0 ]; then
  printf "%s\t%s\t%s\t%s\t%s\t%s\tOK\t%s\n" "$CARRIER" "$BAND" "$EARFCN" "$FREQ" "$BW" "$best" "${pwr:-NA}"
else
  # 미수신: 이번 런은 아무것도 못 받았다. 기존 dst 는 보존(삭제하지 않음).
  if [ -e "$dst" ]; then
    printf "%s\t%s\t%s\t%s\t%s\t0\t미수신(기존 캡처 보존)\t%s\n" "$CARRIER" "$BAND" "$EARFCN" "$FREQ" "$BW" "${pwr:-NA}"
  else
    printf "%s\t%s\t%s\t%s\t%s\t0\t미수신(디코드0)\t%s\n" "$CARRIER" "$BAND" "$EARFCN" "$FREQ" "$BW" "${pwr:-NA}"
  fi
fi
