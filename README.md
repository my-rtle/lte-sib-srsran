# sib_tools — 상용망 SIB → srsRAN sib.conf

상용 LTE 망의 다운링크 방송정보(SIB)를 **LTESniffer(수신 전용)**로 수집하고, 그 값을 그대로 담은
srsRAN_4G `srsenb` **`sib.conf`** 파일을 생성하는 도구 모음. FBS 실험에서 상용망과 동일한 SIB를
내보내는 셀을 세우기 위한 설정 소스로 쓴다.

**수신 전용이다. RF 송출을 하지 않으므로 무인 TX 안전장치(시간제한/중지) 대상이 아니다.**

현재 수집 결과: 통신 3사 12개 대역 중 **10개 완전(SIB1·2·3·5), 1개 부분, 1개 미수신**. 상세·대조는 `REPORT.md`.

> **개인정보**: 원시 pcap에는 실사용자 트래픽(C-RNTI 등)이 섞여 있어 **이 저장소에 포함하지 않는다.**
> 공개물은 SIB 방송정보만 담긴 `out/`의 `sib.conf`·manifest와 도구·보고서뿐이다. pcap은 로컬 `captures/`에만 둔다.

## 구성
| 파일 | 역할 |
|---|---|
| `pcap_to_sibconf.py` | pcap(DLT_USER0=147, srsRAN MAC-LTE framed) → `sib.conf` + `*.manifest.json` 생성 |
| `scan_band.sh` | 대역 1개를 LTESniffer(docker)로 캡처 → `captures/<carrier>_<band>_earfcn<earfcn>.pcap` |
| `scan_best.sh` | 대역 1개를 여러 번 캡처해 **SIB 종류가 가장 많은** 캡처를 보존(플래키 런 대비) |
| `scan_all.sh` | 통신 3사 12개 대역 전수 스캔(대역표 내장), 결과 `captures/scan_results.tsv` |
| `out/` | 생성된 `sib.conf` + 매니페스트 (← 공개물) |
| `captures/` | 수집 pcap + 스캔 결과표 (← 로컬 전용, 비공개) |
| `REPORT.md` | 사업자별 SIB 설정 특이점 보고서 |

## 사전 준비
- USRP B210 연결(수신 안테나는 대상 대역이 **강하게**(≈ -50 dBm 이상) 잡히게 배치).
- LTESniffer docker 컨테이너: `cd ~/ltesniffer && docker compose up -d`
  - UHD 이미지가 비어 있으면: `docker exec ltesniffer uhd_images_downloader`
  - 펌웨어 로드 후 USB 재열거되면 `docker compose restart` 한 번.
- 호스트에 `tshark`(Wireshark 3.6.x) 설치.

## 사용법
```bash
# 전체 대역 스캔(12개)
bash scan_all.sh
cat captures/scan_results.tsv

# 단일 대역만
bash scan_band.sh SKT B5 2500 879000000 10 42     # carrier band earfcn freq_hz bw [dur_s] [gain]

# pcap → sib.conf
python3 pcap_to_sibconf.py captures/SKT_B5_earfcn2500.pcap \
    --carrier SKT --earfcn 2500 --band B5 --bw 10 --limit 20000 --out out
```

## 동작 원리 / 정확성
- `tshark -T pdml`의 `showname`(디코딩 라벨)을 enum 변환의 권위 소스로 사용한다.
  `-T json`의 `show`는 enum **인덱스**라 그대로 쓰면 틀린다(예: `cellBarred` 인덱스 1 = `notBarred`).
- q_rx_lev_min·thresh_serving_low·delta_preamble_msg3·neigh_cell_cnfg 등은 라벨이 아니라 **괄호 안
  raw ASN.1 정수**를 쓴다(srsRAN `sib.conf` 관례와 일치).
- 생성된 `sib.conf`의 **모든 값에 출처 주석**(RRC 필드 + showname + 프레임)을 남긴다 → 감사·역추적 가능.
- 미관측 필수 필드는 지어내지 않고 `// NOT OBSERVED (3GPP default)`로 표기.
- SIB5(인접주파수)는 `inter_freq_carrier_freq_list` 블록으로 렌더한다.
- `nB`는 srsRAN이 문자열로 파싱하므로 따옴표로 출력(`nB = "1";`).
- `sched_info`는 **실제 블록이 있는 SIB만 참조**하도록 정리한다(srsenb는 매핑된 SIB 블록을 필수 파싱).
  미관측 SIB가 매핑에 있으면 제외하고 헤더에 명시한다. sib2가 미관측이면 "srsenb 단독 로드 불가"로 헤더 경고.

## 한계
- LTESniffer는 **FDD LTE, 최대 20 MHz**만 지원(3사 대역 모두 해당).
- 약전계(수신전력 낮음) 대역은 셀 동기·MIB까지만 되고 PDCCH/SIB 디코드가 0건일 수 있다 →
  "미수신"으로 기록된다(지어내지 않음). 안테나를 조정해 재스캔한다.
- SIB2/3/5는 SI 주기가 길어 짧은/약한 캡처에서 누락될 수 있다 → `--limit`를 키우거나 수집 시간을 늘린다.
