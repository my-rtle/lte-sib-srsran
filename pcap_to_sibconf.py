#!/usr/bin/env python3
"""
LTESniffer pcap(DLT_USER0=147, srsRAN MAC-LTE framed) -> srsRAN sib.conf

- tshark PDML 로 SI-RNTI 프레임을 lte-rrc 디섹션. PDML 의 showname(디코딩 라벨)을 권위 소스로 사용
  (JSON 의 show 는 enum '인덱스'라 틀림).
- SIB1/SIB2/SIB3/SIB5/SIB6/SIB7 의 '첫 완전 디코드'를 뽑아 srsRAN sib.conf 형식으로 렌더.
- 모든 값 줄 끝에 출처 주석: # <rrc_field>="<raw showname>" @f<frame>
- 관측 안 된 필수 필드: 값을 지어내지 않고 srsRAN 기본값 + "# NOT OBSERVED" 주석.
- sib.conf 에 대응 키가 없는 관측 필드(Tier B): 블록 끝에 "# UNMAPPED" 주석으로 원문 기록(D-008/사용자 결정).

사용: pcap_to_sibconf.py <pcap> --carrier KT --earfcn 3743 --band B8 --bw 10 [--out dir]
"""
import argparse, hashlib, os, re, subprocess, sys, json, datetime
import xml.etree.ElementTree as ET

DLT_USER = 'uat:user_dlts:"User 0 (DLT=147)","mac-lte","0","","0",""'

# ---------- tshark ----------
def tshark_version():
    try:
        return subprocess.run(["tshark","-v"],capture_output=True,text=True).stdout.splitlines()[0]
    except Exception:
        return "unknown"

def run_pdml(pcap, limit):
    cmd=["tshark","-r",pcap,"-o",DLT_USER,"-Y","mac-lte.rnti-type==4 && lte_rrc","-T","pdml"]
    if limit: cmd+=["-c",str(limit)]
    r=subprocess.run(cmd,capture_output=True,text=True)
    if r.returncode!=0:
        sys.stderr.write(r.stderr[-2000:]); raise SystemExit("tshark failed")
    return r.stdout

# ---------- PDML parsing ----------
def frame_of(packet):
    for f in packet.iter("field"):
        if f.attrib.get("name")=="frame.number":
            return f.attrib.get("show")
    return "?"

def label(e):
    """showname -> 콜론 뒤 토큰에서 ' (idx)' 제거한 라벨. 없으면 show."""
    if e is None: return None
    sn=e.attrib.get("showname")
    if sn is None: return e.attrib.get("show")
    s=sn.split(":",1)[1] if ":" in sn else sn
    s=re.sub(r"\s*\(\d+\)\s*$","",s).strip()
    return s

def raw_showname(e):
    return (e.attrib.get("showname") or e.attrib.get("show") or "").strip()

class Sub:
    """SIB 서브트리 하나. 이름으로 필드를 찾는다(서브트리 내 전역)."""
    def __init__(self, elem, frame):
        self.elem=elem; self.frame=frame
    def _find(self, name):
        for f in self.elem.iter("field"):
            if f.attrib.get("name")==("lte-rrc."+name):
                return f
        return None
    def _findall(self, name):
        return [f for f in self.elem.iter("field") if f.attrib.get("name")==("lte-rrc."+name)]
    def has(self, name): return self._find(name) is not None
    def lab(self, name):
        e=self._find(name); return label(e) if e is not None else None
    def idx(self, name):
        """showname 끝 괄호 안의 raw ASN.1 정수 (예: 'q-RxLevMin: -128dBm (-64)' -> -64)."""
        e=self._find(name)
        if e is None: return None
        sn=e.attrib.get("showname") or ""
        m=re.search(r"\((-?\d+)\)\s*$", sn)
        if m: return int(m.group(1))
        return num(label(e))  # 괄호 없으면 라벨 숫자
    def src(self, name):
        e=self._find(name)
        return (raw_showname(e) if e is not None else None)

def find_sib_subtrees(pdml_xml):
    root=ET.fromstring(pdml_xml)
    out={}   # sibname -> Sub (first)
    for packet in root.iter("packet"):
        fr=frame_of(packet)
        for f in packet.iter("field"):
            nm=f.attrib.get("name","")
            if nm=="lte-rrc.systemInformationBlockType1_element" and "sib1" not in out:
                out["sib1"]=Sub(f,fr)
            m=re.fullmatch(r"lte-rrc\.sib(\d+)_element",nm)
            if m:
                key="sib"+m.group(1)
                if key not in out: out[key]=Sub(f,fr)
    return out

# ---------- converters ----------
def num(tok):
    if tok is None: return None
    m=re.search(r"-?\d+",tok)
    return int(m.group()) if m else None

def boolv(tok):
    if tok is None: return None
    return "true" if tok.strip().lower() in ("true","1") else "false"

ALPHA={"al0":"0","al04":"0.4","al05":"0.5","al06":"0.6","al07":"0.7","al08":"0.8","al09":"0.9","al1":"1.0"}
NB={"fourT":"4","twoT":"2","oneT":"1","halfT":"1/2","quarterT":"1/4","oneEighthT":"1/8","oneSixteenthT":"1/16","oneThirtySecondT":"1/32"}
HOPPING={"interSubFrame":"inter-subframe","intraAndInterSubFrame":"intra-and-inter-subframe"}

def alpha(tok): return ALPHA.get(tok, tok)
def nb(tok): return '"%s"' % NB.get(tok, tok)   # srsRAN은 nB를 문자열로 파싱 → 항상 따옴표
def hopping(tok): return '"%s"'%HOPPING.get(tok, tok)
def barred(tok): return '"NotBarred"' if tok=="notBarred" else '"Barred"'
def reselect(tok): return '"Allowed"' if tok=="allowed" else '"NotAllowed"'
def tat(tok): return '"INFINITY"' if tok=="infinity" else '"%s"'%tok

# ---------- render helpers ----------
class Out:
    def __init__(self): self.lines=[]; self.unmapped=[]; self.dropped=set()
    def __call__(self,s): self.lines.append(s)
    def text(self): return "\n".join(self.lines)

def line(o, indent, key, value, sub, name, default_note=None):
    """key = value;  + 출처 주석. value None 이면 default_note(기본값) + NOT OBSERVED."""
    pad="    "*indent
    if value is None:
        if default_note is None:
            return  # 선택적 필드, 없으면 생략
        o(f"{pad}{key} = {default_note}; // NOT OBSERVED (srsRAN 예시 기본값; 3GPP 규격 기본값 아님)")
    else:
        src=sub.src(name) if (sub and name) else None
        cmt=f"  // {name}=\"{src}\" @f{sub.frame}" if src is not None else ""
        o(f"{pad}{key} = {value};{cmt}")

# ================= SIB renderers =================
def render_sib1(o, s, emitted):
    """emitted = 이 파일에 실제 블록으로 출력되는 SIB 번호 집합(2/3/5...).
    sched_info 는 '블록이 있는 SIB'만 참조하도록 정리한다(srsenb는 매핑된 SIB 블록을 필수 파싱)."""
    o("sib1 =")
    o("{")
    line(o,1,"intra_freq_reselection", reselect(s.lab("intraFreqReselection")) if s.has("intraFreqReselection") else None, s,"intraFreqReselection",'"Allowed"')
    line(o,1,"q_rx_lev_min", s.idx("q_RxLevMin"), s,"q_RxLevMin","-65")
    if s.has("p_Max"): line(o,1,"p_max", num(s.lab("p_Max")), s,"p_Max")
    line(o,1,"cell_barred", barred(s.lab("cellBarred")) if s.has("cellBarred") else None, s,"cellBarred",'"NotBarred"')
    line(o,1,"si_window_length", num(s.lab("si_WindowLength")), s,"si_WindowLength","20")
    # sched_info — 관측된 원본에서 뽑되, 블록이 없는(미관측) SIB 매핑은 제외
    scheds=[f for f in s.elem.iter("field") if f.attrib.get("name")=="lte-rrc.SchedulingInfo_element"]
    entries=[]
    for ei,sc in enumerate(scheds):
        per=None; pere=None
        for ff in sc.iter("field"):
            if ff.attrib.get("name")=="lte-rrc.si_Periodicity": pere=ff; per=num(label(ff)); break
        raw=[num(label(ff)) for ff in sc.iter("field") if ff.attrib.get("name")=="lte-rrc.SIB_Type"]
        kept=[x for x in raw if x in emitted]
        for x in raw:
            if x not in emitted: o.dropped.add(x)
        entries.append((per, pere, raw, kept, ei==0))
    # 첫 엔트리(sib2 묵시)는 유지, 그 외는 매핑이 비면(=참조 SIB 전부 미관측) 제거
    final=[e for e in entries if e[4] or e[3]]
    o("    sched_info =")
    o("    (")
    for j,(per,pere,raw,kept,first) in enumerate(final):
        o("        {")
        pcmt=f'  // si_Periodicity="{raw_showname(pere)}" @f{s.frame}' if pere is not None else ""
        o(f"            si_periodicity = {per if per is not None else 16};{pcmt}")
        if kept:
            missing=[x for x in raw if x not in emitted]
            dn=f"  (원본 {raw} 중 미관측 {missing} 제외)" if missing else ""
            o(f"            si_mapping_info = [ {', '.join(str(x) for x in kept)} ];  // SIB_Type{dn}")
        else:
            o("            si_mapping_info = [ ];  // (sib2 묵시)")
        o("        }"+("," if j<len(final)-1 else ""))
    o("    );")
    line(o,1,"system_info_value_tag", num(s.lab("systemInfoValueTag")), s,"systemInfoValueTag","0")
    o("};")
    o("")

def render_sib2(o, s):
    o("sib2 =")
    o("{")
    o("    rr_config_common_sib =")
    o("    {")
    o("        rach_cnfg =")
    o("        {")
    line(o,3,"num_ra_preambles", num(s.lab("numberOfRA_Preambles")), s,"numberOfRA_Preambles","52")
    line(o,3,"preamble_init_rx_target_pwr", num(s.lab("preambleInitialReceivedTargetPower")), s,"preambleInitialReceivedTargetPower","-104")
    line(o,3,"pwr_ramping_step", num(s.lab("powerRampingStep")), s,"powerRampingStep","6")
    line(o,3,"preamble_trans_max", num(s.lab("preambleTransMax")), s,"preambleTransMax","10")
    line(o,3,"ra_resp_win_size", num(s.lab("ra_ResponseWindowSize")), s,"ra_ResponseWindowSize","10")
    line(o,3,"mac_con_res_timer", num(s.lab("mac_ContentionResolutionTimer")), s,"mac_ContentionResolutionTimer","64")
    line(o,3,"max_harq_msg3_tx", num(s.lab("maxHARQ_Msg3Tx")), s,"maxHARQ_Msg3Tx","4")
    o("        };")
    o("        bcch_cnfg =")
    o("        {")
    line(o,3,"modification_period_coeff", num(s.lab("modificationPeriodCoeff")), s,"modificationPeriodCoeff","16")
    o("        };")
    o("        pcch_cnfg =")
    o("        {")
    line(o,3,"default_paging_cycle", num(s.lab("defaultPagingCycle")), s,"defaultPagingCycle","32")
    line(o,3,"nB", nb(s.lab("nB")) if s.has("nB") else None, s,"nB",'"1"')
    o("        };")
    o("        prach_cnfg =")
    o("        {")
    line(o,3,"root_sequence_index", num(s.lab("rootSequenceIndex")), s,"rootSequenceIndex","128")
    o("            prach_cnfg_info =")
    o("            {")
    line(o,4,"high_speed_flag", boolv(s.lab("highSpeedFlag")), s,"highSpeedFlag","false")
    line(o,4,"prach_config_index", num(s.lab("prach_ConfigIndex")), s,"prach_ConfigIndex","3")
    line(o,4,"prach_freq_offset", num(s.lab("prach_FreqOffset")), s,"prach_FreqOffset","4")
    line(o,4,"zero_correlation_zone_config", num(s.lab("zeroCorrelationZoneConfig")), s,"zeroCorrelationZoneConfig","5")
    o("            };")
    o("        };")
    o("        pdsch_cnfg =")
    o("        {")
    line(o,3,"p_b", num(s.lab("p_b")), s,"p_b","1")
    line(o,3,"rs_power", num(s.lab("referenceSignalPower")), s,"referenceSignalPower","0")
    o("        };")
    o("        pusch_cnfg =")
    o("        {")
    line(o,3,"n_sb", num(s.lab("n_SB")), s,"n_SB","1")
    line(o,3,"hopping_mode", hopping(s.lab("hoppingMode")) if s.has("hoppingMode") else None, s,"hoppingMode",'"inter-subframe"')
    line(o,3,"pusch_hopping_offset", num(s.lab("pusch_HoppingOffset")), s,"pusch_HoppingOffset","2")
    line(o,3,"enable_64_qam", boolv(s.lab("enable64QAM")), s,"enable64QAM","false")
    o("            ul_rs =")
    o("            {")
    line(o,4,"cyclic_shift", num(s.lab("cyclicShift")), s,"cyclicShift","0")
    line(o,4,"group_assignment_pusch", num(s.lab("groupAssignmentPUSCH")), s,"groupAssignmentPUSCH","0")
    line(o,4,"group_hopping_enabled", boolv(s.lab("groupHoppingEnabled")), s,"groupHoppingEnabled","false")
    line(o,4,"sequence_hopping_enabled", boolv(s.lab("sequenceHoppingEnabled")), s,"sequenceHoppingEnabled","false")
    o("            };")
    o("        };")
    o("        pucch_cnfg =")
    o("        {")
    line(o,3,"delta_pucch_shift", num(s.lab("deltaPUCCH_Shift")), s,"deltaPUCCH_Shift","1")
    line(o,3,"n_rb_cqi", num(s.lab("nRB_CQI")), s,"nRB_CQI","1")
    line(o,3,"n_cs_an", num(s.lab("nCS_AN")), s,"nCS_AN","0")
    line(o,3,"n1_pucch_an", num(s.lab("n1PUCCH_AN")), s,"n1PUCCH_AN","12")
    o("        };")
    o("        ul_pwr_ctrl =")
    o("        {")
    line(o,3,"p0_nominal_pusch", num(s.lab("p0_NominalPUSCH")), s,"p0_NominalPUSCH","-85")
    line(o,3,"alpha", alpha(s.lab("alpha")) if s.has("alpha") else None, s,"alpha","0.7")
    line(o,3,"p0_nominal_pucch", num(s.lab("p0_NominalPUCCH")), s,"p0_NominalPUCCH","-107")
    o("            delta_flist_pucch =")
    o("            {")
    line(o,4,"format_1", num(s.lab("deltaF_PUCCH_Format1")), s,"deltaF_PUCCH_Format1","0")
    line(o,4,"format_1b", num(s.lab("deltaF_PUCCH_Format1b")), s,"deltaF_PUCCH_Format1b","3")
    line(o,4,"format_2", num(s.lab("deltaF_PUCCH_Format2")), s,"deltaF_PUCCH_Format2","1")
    line(o,4,"format_2a", num(s.lab("deltaF_PUCCH_Format2a")), s,"deltaF_PUCCH_Format2a","2")
    line(o,4,"format_2b", num(s.lab("deltaF_PUCCH_Format2b")), s,"deltaF_PUCCH_Format2b","2")
    o("            };")
    line(o,3,"delta_preamble_msg3", s.idx("deltaPreambleMsg3"), s,"deltaPreambleMsg3","6")
    o("        };")
    line(o,2,"ul_cp_length", '"%s"'%s.lab("ul_CyclicPrefixLength") if s.has("ul_CyclicPrefixLength") else None, s,"ul_CyclicPrefixLength",'"len1"')
    o("    };")
    o("    ue_timers_and_constants =")
    o("    {")
    for k,src in (("t300","t300"),("t301","t301"),("t310","t310"),("n310","n310"),("t311","t311"),("n311","n311")):
        line(o,2,k, num(s.lab(src)), s,src, {"t300":"2000","t301":"100","t310":"200","n310":"1","t311":"10000","n311":"1"}[k])
    o("    };")
    o("    freqInfo =")
    o("    {")
    o(f"        ul_carrier_freq_present = {'true' if s.has('ul_CarrierFreq') else 'false'};  // ul_CarrierFreq observed={s.has('ul_CarrierFreq')}")
    o(f"        ul_bw_present = {'true' if s.has('ul_Bandwidth') else 'false'};")
    line(o,2,"additional_spectrum_emission", num(s.lab("additionalSpectrumEmission")), s,"additionalSpectrumEmission","1")
    o("    };")
    line(o,1,"time_alignment_timer", tat(s.lab("timeAlignmentTimerCommon")) if s.has("timeAlignmentTimerCommon") else None, s,"timeAlignmentTimerCommon",'"INFINITY"')
    o("};")
    o("")

def render_sib3(o, s):
    o("sib3 =")
    o("{")
    o("    cell_reselection_common = {")
    line(o,2,"q_hyst", num(s.lab("q_Hyst")), s,"q_Hyst","2")
    o("    },")
    o("    cell_reselection_serving = {")
    if s.has("s_NonIntraSearch"): line(o,2,"s_non_intra_search", s.idx("s_NonIntraSearch"), s,"s_NonIntraSearch")
    line(o,2,"thresh_serving_low", s.idx("threshServingLow"), s,"threshServingLow","2")
    line(o,2,"cell_resel_prio", num(s.lab("cellReselectionPriority")), s,"cellReselectionPriority","6")
    o("    },")
    o("    intra_freq_reselection = {")
    line(o,2,"q_rx_lev_min", s.idx("q_RxLevMin"), s,"q_RxLevMin","-61")
    if s.has("p_Max"): line(o,2,"p_max", num(s.lab("p_Max")), s,"p_Max")
    if s.has("s_IntraSearch"): line(o,2,"s_intra_search", s.idx("s_IntraSearch"), s,"s_IntraSearch")
    line(o,2,"presence_ant_port_1", boolv(s.lab("presenceAntennaPort1")), s,"presenceAntennaPort1","true")
    line(o,2,"neigh_cell_cnfg", s.idx("neighCellConfig"), s,"neighCellConfig","1")
    line(o,2,"t_resel_eutra", num(s.lab("t_ReselectionEUTRA")), s,"t_ReselectionEUTRA","1")
    o("    }")
    o("};")
    o("")

def render_sib5(o, s):
    """SIB5(인접 E-UTRA 주파수) → sib5 블록. inter_freq_carrier_freq_list 항목별 렌더.
    srsRAN sib.conf 키: dl_carrier_freq, q_rx_lev_min(raw), t_resel_eutra, thresh_x_high/low(raw),
    allowed_meas_bw(mbwN→N), presence_ant_port_1, cell_resel_prio, neigh_cell_cfg(raw; 주의: sib3는 _cnfg),
    q_offset_freq(dB값)."""
    items=[f for f in s.elem.iter("field") if f.attrib.get("name")=="lte-rrc.InterFreqCarrierFreqInfo_element"]
    o("sib5 =")
    o("{")
    o("    inter_freq_carrier_freq_list =")
    o("    (")
    for i,it in enumerate(items):
        sub=Sub(it, s.frame)
        o("        {")
        line(o,3,"dl_carrier_freq", num(sub.lab("dl_CarrierFreq")), sub,"dl_CarrierFreq")
        line(o,3,"q_rx_lev_min", sub.idx("q_RxLevMin"), sub,"q_RxLevMin")
        line(o,3,"t_resel_eutra", num(sub.lab("t_ReselectionEUTRA")), sub,"t_ReselectionEUTRA")
        line(o,3,"thresh_x_high", sub.idx("threshX_High"), sub,"threshX_High")
        line(o,3,"thresh_x_low", sub.idx("threshX_Low"), sub,"threshX_Low")
        if sub.has("allowedMeasBandwidth"): line(o,3,"allowed_meas_bw", num(sub.lab("allowedMeasBandwidth")), sub,"allowedMeasBandwidth")
        line(o,3,"presence_ant_port_1", boolv(sub.lab("presenceAntennaPort1")), sub,"presenceAntennaPort1","true")
        if sub.has("cellReselectionPriority"): line(o,3,"cell_resel_prio", num(sub.lab("cellReselectionPriority")), sub,"cellReselectionPriority")
        if sub.has("neighCellConfig"): line(o,3,"neigh_cell_cfg", sub.idx("neighCellConfig"), sub,"neighCellConfig")
        if sub.has("q_OffsetFreq"): line(o,3,"q_offset_freq", num(sub.lab("q_OffsetFreq")), sub,"q_OffsetFreq")
        o("        }"+("," if i<len(items)-1 else ""))
    o("    );")
    o("};")
    o("")

def render_sib_generic(o, s, name):
    """SIB4/6/7 등: 자동 완전 매핑 대신, 관측 필드를 주석 블록으로 보존(사람이 확인)."""
    o(f"// ===== {name} 관측됨 (frame {s.frame}) — 아래는 관측 원문. sib.conf 반영은 사람이 확인 =====")
    seen=set()
    for f in s.elem.iter("field"):
        nm=f.attrib.get("name","")
        if not nm.startswith("lte-rrc."): continue
        sn=f.attrib.get("showname")
        if not sn: continue
        if re.search(r"(per\.|_tree|optional_field_bit|extension_bit|sequence_of_length|choice_index)",nm): continue
        key=(nm,sn)
        if key in seen: continue
        seen.add(key)
        o(f"//   {sn}")
    o("")

# ================= main =================
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--carrier",required=True)
    ap.add_argument("--earfcn",required=True)
    ap.add_argument("--band",default="")
    ap.add_argument("--bw",default="")
    ap.add_argument("--limit",type=int,default=600)
    ap.add_argument("--out",default=".")
    a=ap.parse_args()

    pdml=run_pdml(a.pcap,a.limit)
    subs=find_sib_subtrees(pdml)

    sha=hashlib.sha256(open(a.pcap,"rb").read()).hexdigest()
    now=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # 실제 블록으로 출력하는 SIB 집합(srsenb가 sched_info 매핑 대상 블록을 필수 파싱하므로)
    emitted={n for n in (2,3,5) if f"sib{n}" in subs}

    # --- 본문 렌더 ---
    o=Out()
    if "sib1" in subs: render_sib1(o,subs["sib1"],emitted)
    else: o("# sib1 NOT OBSERVED\n")
    if "sib2" in subs: render_sib2(o,subs["sib2"])
    else: o("# sib2 NOT OBSERVED\n")
    if "sib3" in subs: render_sib3(o,subs["sib3"])
    else: o("# sib3 NOT OBSERVED\n")
    if "sib5" in subs: render_sib5(o,subs["sib5"])
    for n in ("sib4","sib6","sib7","sib8"):
        if n in subs: render_sib_generic(o,subs[n],n)

    # --- 로드 가능성 판정(헤더용) ---
    loadable = ("sib2" in subs)   # srsenb는 sib2 블록을 항상 파싱
    warn=[]
    if not loadable:
        warn.append("# ⚠ 경고: 이 파일은 srsenb에 그대로 로드되지 않는다 — sib2 미관측. 관측된 SIB만 포함(미완성).")
    if o.dropped:
        warn.append(f"# 참고: sched_info에서 미관측 SIB {sorted(o.dropped)} 매핑을 제외했다"
                    f"(실제 망은 스케줄하지만 이 캡처에서 해당 SIB 블록 미획득). 재스캔 시 자동 포함됨.")
    if loadable and not o.dropped:
        warn.append("# 상태: 관측된 SIB로 구성, sched_info는 포함된 블록만 참조(srsenb sib.conf 형식과 호환).")

    hdr=[]
    hdr.append(f"# srsRAN sib.conf  —  {a.carrier} {a.band} EARFCN {a.earfcn} ({a.bw} MHz)")
    hdr.append("# 생성: 상용망 다운링크 SIB를 LTESniffer로 수신 → PDML showname 추출 (sib_tools/pcap_to_sibconf.py)")
    hdr.append(f"# 원본 pcap: {os.path.basename(a.pcap)}  sha256={sha}")
    hdr.append(f"# tshark: {tshark_version()}   생성시각(UTC): {now}")
    hdr.append(f"# 관측된 SIB: {', '.join(sorted(subs, key=lambda x:int(re.sub(r'[^0-9]','',x) or 0)))}")
    hdr+=warn
    hdr.append("# 각 값 끝 주석 = 원본 RRC 필드와 showname, @f=프레임. NOT OBSERVED=미관측(값 지어내지 않음).")
    hdr.append("")

    base=f"sib_{a.carrier}_{a.band}_earfcn{a.earfcn}" if a.band else f"sib_{a.carrier}_earfcn{a.earfcn}"
    os.makedirs(a.out,exist_ok=True)
    conf_path=os.path.join(a.out,base+".conf")
    open(conf_path,"w").write("\n".join(hdr)+"\n"+o.text()+"\n")

    meta={"carrier":a.carrier,"earfcn":a.earfcn,"band":a.band,"bw":a.bw,
          "pcap":os.path.basename(a.pcap),"pcap_sha256":sha,"tshark":tshark_version(),
          "generated_utc":now,"sibs_observed":sorted(subs),
          "sib_source_frame":{k:v.frame for k,v in subs.items()},
          "srsenb_loadable":loadable,"sched_dropped_sibs":sorted(o.dropped),
          "mapping_rule_version":"2026-12-28b"}
    open(os.path.join(a.out,base+".manifest.json"),"w").write(json.dumps(meta,ensure_ascii=False,indent=2))
    print(conf_path)

if __name__=="__main__":
    main()
