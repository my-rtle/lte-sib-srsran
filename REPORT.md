# 통신 3사 LTE SIB 설정 특이점 보고서

상용 LTE 망의 다운링크 방송정보(SIB)를 **LTESniffer(수신 전용)**로 수집하고, srsRAN_4G `srsenb`
`sib.conf` 형식으로 변환한 결과를 사업자별로 비교·정리한 것이다. 수치는 모두 캡처한 pcap에서 추출했으며,
각 `sib.conf`의 값마다 원본 RRC 필드·tshark showname·프레임 번호가 주석으로 달려 있어 역추적할 수 있다.

> **역할 경계:** 이 보고서는 관측된 설정값을 **정리·대조**만 한다. "어느 사업자가 더 안전하다/취약하다"
> 같은 **판정은 하지 않는다.** 해석과 결론은 사람이 내린다.

- 생성 도구: `pcap_to_sibconf.py` (tshark 3.6.2 PDML `showname` 기반)
- 수집: 2026-12-28~29 (UTC) · USRP B210 · LTESniffer DL 모드 `-m 0` (수신 전용, RF 송출 없음)
- 대역표 출처: "통신 3사 LTE EARFCN 정리" (DL 중심주파수)

---

## 1. 캡처 커버리지 — 12개 중 10개 완전, 1개 부분, 1개 미수신

| 사업자 | Band | EARFCN | DL(MHz) | BW | 수신 SIB | 상태 |
|---|---|---|---|---|---|---|
| SKT | B1 | 275 | 2137.5 | 15 | 1·2·3·5 | ✅ 완전 |
| SKT | B3 | 1350 | 1820.0 | 20 | 1·2·3·5 | ✅ 완전 |
| SKT | B5 | 2500 | 879.0 | 10 | 1·2·3·5 | ✅ 완전 |
| SKT | B7 | 3200 | 2665.0 | 10 | 1·2·3·5 | ✅ 완전 |
| SKT | B7 | 2850 | 2630.0 | 20 | 3 | ⚠ 부분 |
| KT | B3 | 1550 | 1840.0 | 20 | 1·2·3·5 | ✅ 완전 |
| KT | B3 | 1694 | 1854.4 | 10 | 1·2·3·5 | ✅ 완전 |
| KT | B8 | 3743 | 954.3 | 10 | 1·2·3·5 | ✅ 완전 |
| KT | B1 | 475 | 2157.5 | 15 | — | ✗ 미수신 |
| LG U+ | B1 | 100 | 2120.0 | 20 | 1·2·3·5 | ✅ 완전 |
| LG U+ | B5 | 2600 | 889.0 | 10 | 1·2·3·5 | ✅ 완전 |
| LG U+ | B7 | 3050 | 2650.0 | 20 | 1·2·3·5 | ✅ 완전 |

**초기에 안 잡히던 문제의 원인**: B210은 `-A 1`일 때 **RF-A의 RX2 포트**로 수신하는데, 안테나가 TX/RX
포트에 꽂혀 있었다. 즉 RX 포트엔 안테나가 없어 **누설 신호만** 들어왔고, 그래서 아주 강한 4개 대역만
겨우 잡혔다. 안테나를 RX2로 옮긴 뒤 10개 대역이 완전 수신됐다.

**남은 2개 (하드웨어/환경 한계, 소프트웨어로 해결 불가)**:
- **SKT B7/2850**: 수신전력이 −2~−8 dBm로 과도하게 강해 **ADC 과입력(클리핑)**. AGC·고정게인(10/20/30)
  모두 복조 실패, 드물게만 디코드됨(그때도 SIB3만). → 안테나-B210 사이 **감쇠기 10~20 dB** 필요.
- **KT B1/475**: 10여 회 전부 0패킷, 셀 ID가 매번 바뀜(PCI 31/139 혼재) = **동일채널 간섭**. 게인·시간·반복
  무관하게 복조 불가. → **안테나 위치/방향 변경** 또는 다른 시간대 재시도 필요.

재스캔은 안테나/감쇠기 조정 후 `bash scan_all.sh`(또는 대역별 `scan_best.sh`)로 동일 파이프라인에서 자동 생성된다.

---

## 2. 산출물

10개 완전 대역 + 1개 부분 대역의 `sib.conf`(+ 대역별 `*.manifest.json`)가 `out/`에 있다. 형식은
srsRAN_4G `srsenb` `sib.conf`와 동일(sib1/sib2/sib3/sib5 블록, `sib.conf.example`·`enb_cfg_parser.cc`로 대조).

- **srsenb 로드 가능**: 완전 10개 대역(sib2 포함, sched_info가 실존 블록만 참조).
- SKT B7/2850(부분, SIB3만)은 sib2 미관측 → 단독 로드 불가(헤더에 ⚠ 명시). 재스캔으로 보강.
- 각 conf 헤더/매니페스트에 재현정보(pcap sha256, tshark 버전, 생성 UTC, 관측 SIB, 소스 프레임,
  `srsenb_loadable`, `sched_dropped_sibs`) 기록. 형식은 srsRAN 예시·파서와 대조했으나 실장비 기동 검증은 미실시.

> **개인정보 주의**: 원시 pcap에는 실사용자 트래픽(C-RNTI 등)이 포함되므로 **공개 저장소에 올리지 않는다.**
> 공개물은 SIB 방송정보만 담긴 `sib.conf`·manifest와 도구·보고서뿐이다.

---

## 3. 사업자별 핵심 SIB 값 대조 (완전 수신 10개 대역)

| 항목 | SKT B1 | SKT B3 | SKT B5 | SKT B7/3200 | KT B3/1550 | KT B3/1694 | KT B8 | LGU B1 | LGU B5 | LGU B7 |
|---|---|---|---|---|---|---|---|---|---|---|
| **si_window_length** | 20 | 20 | 20 | 20 | **10** | 10 | 10 | **40** | 40 | 40 |
| **q_rx_lev_min**(SIB1) | -64 | -64 | -64 | -64 | -64 | -64 | -64 | **-57** | -64 | **-57** |
| **default_paging_cycle** | rf64 | rf64 | rf64 | rf64 | **rf128** | rf128 | rf128 | rf128 | rf128 | rf128 |
| **num_ra_preambles** | 60 | 60 | 60 | 60 | **48** | 48 | 48 | **52** | 52 | 52 |
| **prach_config_index** | 5 | 5 | 5 | 5 | 5 | 5 | 5 | **3** | 3 | 3 |
| **mac_con_res_timer** | sf48 | sf48 | sf48 | sf48 | **sf64** | sf64 | sf64 | sf64 | sf64 | sf64 |
| **p0_nominal_pusch** | -86 | -86 | -86 | -86 | **-77** | -77 | -77 | **-67** | -67 | -67 |
| **time_alignment_timer** | INFINITY | INFINITY | INFINITY | INFINITY | INFINITY | INFINITY | INFINITY | INFINITY | INFINITY | INFINITY |
| **sib3 q_hyst**(dB) | 2 | 4 | 4 | 2 | 4 | 4 | 4 | 2 | 2 | 2 |
| **sib3 cell_resel_prio** | 7 | 7 | 3 | 7 | 5 | 5 | 5 | 6 | 2 | 6 |
| **sib3 thresh_serving_low** | 11 | 9 | 4 | 13 | 14 | 14 | 11 | 0 | 7 | 0 |
| **root_sequence_index** | 380 | 380 | 380 | 600 | 560 | 310 | 110 | 620 | 380 | 620 |
| **SI 스케줄**(주기:[SIB]) | 32:[] 32:[3] 128:[5] | 〃 | 〃 | 〃 | 16:[] 32:[3] 64:[5] | 〃 | 〃 | 16:[] 32:[3,5] | 〃 | 〃 |

(raw 정수 표기는 srsRAN sib.conf 관례: q_rx_lev_min·thresh_serving_low 등은 RRC ASN.1 원시값)

---

## 4. 관측된 특이점 (사실 정리, 판정 아님)

10개 대역(SKT 4·KT 3·LGU+ 3)을 보면, 많은 SIB 값이 **사업자 단위로 고정된 템플릿**이고 일부만 셀/대역별이다.

**(1) 사업자별로 완벽히 일관된 값 (대역이 달라도 동일) — 사업자 지문**

| 항목 | SKT | KT | LG U+ |
|---|---|---|---|
| si_window_length | **ms20** | **ms10** | **ms40** |
| default_paging_cycle | **rf64**(0.64s) | **rf128**(1.28s) | rf128 |
| num_ra_preambles | 60 | 48 | 52 |
| prach_config_index | 5 | 5 | 3 |
| mac_con_res_timer | sf48 | sf64 | sf64 |
| p0_nominal_pusch | **-86 dBm** | **-77 dBm** | **-67 dBm** |
| SI 스케줄 | SIB3·SIB5 **분리**, SIB5 @rf128 | SIB3·SIB5 **분리**, SIB5 @rf64 | SIB3+SIB5 **한 SI에 묶음** @rf32 |

→ SI 윈도우 길이, 페이징 주기, PRACH 설정, UL 전력제어 타깃이 사업자마다 뚜렷이 다르며 자사 전 대역에 동일 적용.
  특히 `p0_nominal_pusch`가 SKT −86 < KT −77 < LG U+ −67로 사업자별로 명확히 갈린다.

**(2) SI 전달 설계 차이**
- `si_window_length` KT ms10 < SKT ms20 < LG U+ ms40 — SI 전송 시간창이 사업자마다 3단계로 다름.
- KT·SKT는 SIB3와 SIB5를 **서로 다른 SI 메시지**로 나눠 보내고(SIB5 주기 SKT rf128 / KT rf64),
  LG U+는 **SIB3와 SIB5를 하나의 SI(주기 rf32)에 묶어** 보낸다.
- `default_paging_cycle` SKT rf64(0.64초)가 KT·LG U+ rf128(1.28초)보다 짧다.

**(3) 셀 선택 임계 q_rx_lev_min**
- SKT·KT는 전 대역 -64(=-128 dBm, 사실상 하한). LG U+는 B1·B7에서 **-57(=-114 dBm)**로 더 높고 B5는 -64로 혼재.

**(4) 셀/대역별로 달라지는 값**
- `root_sequence_index`(PRACH 시퀀스 계획)는 셀마다 다름. 단 SKT B1·B3·B5가 380으로 동일 — 동일 사이트/공통 계획 가능성.
- `sib3 cell_resel_prio`·`thresh_serving_low`·`q_hyst`는 대역별 재선택 튜닝으로 차이.

**(5) 3G/2G 인접 SIB 부재**
- 완전 수신 10개 대역 어디에도 **SIB6(UTRA/3G)·SIB7(GERAN/2G)가 없다**. SIB5(E-UTRA 인접주파수)만 존재.
  (2G/3G 종료와 일관.)

**(6) 인접주파수(SIB5)가 자사 대역과 일치 — 추출 정확성 교차검증**
- 각 대역 SIB5의 인접 EARFCN 목록이 해당 사업자가 실제 보유한 대역(대역표)과 일치한다.
  예: SKT B5 SIB5 = 2850·275·1350·3200(+9410), KT B8 SIB5 = 1550·450·1694·475(+9410). → 추출이 올바름을 방증.

---

## 5. 검증·감사성

- 각 `sib.conf`의 **모든 값에 출처 주석**(원본 RRC 필드 + tshark showname + 프레임). 예:
  `q_rx_lev_min = -64;  // q_RxLevMin="q-RxLevMin: -128dBm (-64)" @f4`
- enum 변환은 PDML `showname`(디코딩 라벨)을 권위 소스로 사용. `-T json`의 `show`는 enum **인덱스**라
  그대로 쓰면 틀림(예: cellBarred 인덱스 1 = notBarred) → PDML로 전환.
- q_rx_lev_min·thresh_serving_low·delta_preamble_msg3·neigh_cell_cnfg 등은 라벨이 아니라 **괄호 안 raw
  ASN.1 정수**를 쓰도록 필드별 구분(srsRAN 관례와 일치).
- 미관측 필수 필드는 지어내지 않고 `// NOT OBSERVED`로 표시. SIB2/3/5가 긴 SI 주기 탓에 안 잡히면 "부분"으로 기록.
- 독립 리뷰(reviewer)로 srsRAN 파서·예시와 대조해 로드 차단 결함 수정: `nB` 문자열화, `sched_info`가
  실존 SIB 블록만 참조, SIB5 블록 렌더. 캡처 스크립트의 종료 교착·데이터 손실 버그도 수정(`timeout -k`, SIB수 기준 보존).
