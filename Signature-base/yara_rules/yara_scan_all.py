#!/usr/bin/env python3
import os
import sys
import time
import yara

# Cố gắng import pefile để phân tích cấu trúc PE (Loki / Manalyze style)
try:
    import pefile
    HAS_PEFILE = True
except ImportError:
    HAS_PEFILE = False

STANDARD_PE_SECTIONS = {
    ".text", ".data", ".rdata", ".idata", ".edata", ".rsrc",
    ".reloc", ".pdata", ".xdata", ".tls", ".bss", ".crt", ".cormeta"
}

def analyze_pe_heuristics(filepath):
    """
    Phân tích dị thường cấu trúc PE (tương tự Loki / Manalyze).
    Phát hiện các mẫu shellcode stager / msfvenom template.
    """
    if not HAS_PEFILE:
        return []

    anomalies = []
    try:
        pe = pefile.PE(filepath, fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]
        ])

        # 1. Kiểm tra Import Table bất thường (Dấu hiệu shellcode loader)
        imports = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode("utf-8", errors="ignore").lower()
                for imp in entry.imports:
                    imp_name = imp.name.decode("utf-8", errors="ignore") if imp.name else ""
                    imports.append((dll_name, imp_name))

        # Shellcode loader kinh điển: chỉ import 1-2 hàm cấp phát/đổi quyền bộ nhớ
        imported_funcs = [func for _, func in imports if func]
        if len(imported_funcs) <= 2 and any(f in ["VirtualProtect", "VirtualAlloc", "WriteProcessMemory"] for f in imported_funcs):
            anomalies.append({
                "rule": "PE_Heuristic_SuspiciousLoaderImports",
                "category": "ALERT",
                "score": 85,
                "desc": f"Import table bất thường: Chỉ import hàm thực thi bộ nhớ ({', '.join(imported_funcs)})",
                "identifiers": imported_funcs
            })

        # 2. Kiểm tra Section Name dị thường (msfvenom sinh ngẫu nhiên section 5 ký tự)
        for s in pe.sections:
            sec_name = s.Name.decode("utf-8", errors="ignore").strip("\x00")
            sec_name_clean = sec_name.strip(".").lower()
            if sec_name.lower() not in STANDARD_PE_SECTIONS:
                # Nếu là section 4-6 ký tự chữ cái ngẫu nhiên và không phải UPX
                if len(sec_name_clean) in [4, 5] and sec_name_clean.isalpha() and not sec_name_clean.startswith("upx"):
                    anomalies.append({
                        "rule": "PE_Heuristic_RandomSectionName",
                        "category": "WARNING",
                        "score": 50,
                        "desc": f"Section khả nghi với tên ngẫu nhiên: '{sec_name}'",
                        "identifiers": [sec_name]
                    })

        pe.close()
    except Exception:
        pass

    return anomalies


def evaluate_rule_threat(match, rule_file, rules_dir):
    """
    Phân loại rule theo chuẩn công cụ EDR / Threat Hunting (Loki / THOR):
    - ALERT   : Chữ ký mã độc, exploit, stager xác thực (Score: 80 - 100)
    - WARNING : Kỹ thuật lẩn tránh (Anti-debug, Evasion), Packer khả nghi (Score: 30 - 50)
    - NOTICE  : Nhận diện compiler, PEID, utils (Score: 0 - Không tính điểm độc hại)
    """
    rule_name_lower = match.rule.lower()
    rel_path = os.path.relpath(rule_file, rules_dir).lower()

    # Danh sách các rule compiler / format / utility / Win32 API thông dụng luôn coi là NOTICE
    format_rules = [
        "ispe", "iswindows", "hasrich", "pe_", "contains_base64",
        "domain", "email", "base64", "hasdebugdata", "isconsole",
        "microsoft_visual_cpp", "borland", "delphi", "gcc", "peid",
        "anti_dbg", "debuggerexception__consolectrl", "debuggerexception__setconsolectrl"
    ]
    if any(k in rule_name_lower for k in format_rules):
        return "NOTICE", 0

    if "/utils/" in rel_path or "/crypto/" in rel_path or "/packers/" in rel_path:
        return "NOTICE", 0

    # Lấy score khai báo sẵn trong metadata
    meta_score = None
    if hasattr(match, "meta") and isinstance(match.meta, dict):
        if "score" in match.meta:
            try:
                meta_score = int(match.meta["score"])
            except (ValueError, TypeError):
                pass
        if match.meta.get("category") in ["util", "info"] or match.meta.get("type") == "info":
            return "NOTICE", 0

    # 1. ALERT: Mã độc, exploit, tool tấn công, payload generator
    malware_keywords = [
        "apt_", "mal_", "crime_", "exploit_", "hacktool_", "webshell_",
        "trojan", "ransomware", "backdoor", "rootkit", "stealer",
        "shikataganai", "meterpreter", "metasploit", "msf_", "cobaltstrike",
        "mimikatz", "payload_template"
    ]
    if any(k in rule_name_lower for k in malware_keywords):
        score = meta_score if meta_score and meta_score >= 70 else 90
        return "ALERT", score

    if any(k in rel_path for k in ["/malware/", "/exploit_kits/", "/cve_rules/", "/webshells/", "/maldocs/"]):
        score = meta_score if meta_score and meta_score >= 70 else 85
        return "ALERT", score

    # 2. WARNING: Evasion, Anti-debug, Anti-VM (chỉ tăng độ nghi vấn, không tự kết luận mã độc)
    if "/antidebug_antivm/" in rel_path or any(k in rule_name_lower for k in ["antidebug", "antivm", "evasion", "anti_dbg"]):
        return "WARNING", 35

    if meta_score is not None:
        if meta_score >= 75:
            return "ALERT", meta_score
        elif meta_score >= 40:
            return "WARNING", meta_score
        return "NOTICE", 0

    return "WARNING", 40


def scan_file(payload_path, rules_dir, threshold=50.0):
    if not os.path.isfile(payload_path):
        print(f"[-] Lỗi: Không tìm thấy file '{payload_path}'")
        sys.exit(1)

    if not os.path.isdir(rules_dir):
        print(f"[-] Lỗi: Không tìm thấy thư mục rules '{rules_dir}'")
        sys.exit(1)

    print("=" * 72)
    print(f"[*] TARGET PAYLOAD : {payload_path}")
    print(f"[*] THƯ MỤC RULES  : {rules_dir}")
    print(f"[*] NGƯỠNG MALWARE : {threshold:.1f}%")
    print("=" * 72)

    start_time = time.time()

    # Thu thập tất cả file rules (bỏ qua các file index include trùng lặp)
    rule_paths = []
    for root, _, files in os.walk(rules_dir):
        for file in files:
            if file.endswith(("_index.yar", "index.yar", "index_w_mobile.yar")):
                continue
            if file.endswith((".yar", ".yara")):
                rule_paths.append(os.path.join(root, file))

    total_rules = len(rule_paths)
    print(f"[*] Đã nạp {total_rules} file YARA rules. Tiến hành quét...\n")

    # Các biến externals cần thiết cho rules Florian Roth (signature-base)
    file_ext = os.path.splitext(payload_path)[1].lstrip(".").lower()
    externals = {
        "filename": os.path.basename(payload_path),
        "filepath": payload_path,
        "extension": file_ext,
        "filetype": "PE32 executable",
        "filemode": 0,
        "md5": "0" * 32,
        "id": 1,
        "owner": "root",
        "group": "root",
        "unpack_parent": "",
        "unpack_source": ""
    }

    alert_matches = []
    warning_matches = []
    notice_matches = []
    compiled_count = 0
    failed_count = 0

    for idx, rpath in enumerate(rule_paths, start=1):
        try:
            try:
                rules = yara.compile(filepath=rpath)
            except yara.SyntaxError:
                rules = yara.compile(filepath=rpath, externals=externals)

            compiled_count += 1
            matches = rules.match(payload_path, externals=externals)
            if matches:
                for match in matches:
                    cat, score = evaluate_rule_threat(match, rpath, rules_dir)
                    
                    # Trích xuất identifier
                    idents = []
                    for s in match.strings[:3]:
                        idents.append(str(getattr(s, "identifier", s[1] if isinstance(s, (list, tuple)) else str(s))))

                    rec = {
                        "rule": match.rule,
                        "file": os.path.relpath(rpath, rules_dir),
                        "score": score,
                        "identifiers": idents
                    }

                    if cat == "ALERT":
                        alert_matches.append(rec)
                    elif cat == "WARNING":
                        warning_matches.append(rec)
                    else:
                        notice_matches.append(rec)

        except Exception:
            failed_count += 1

        if idx % 100 == 0 or idx == total_rules:
            print(f"    ... Tiến độ: {idx}/{total_rules} rules", end="\r")

    # Phân tích PE Heuristics (Bổ trợ YARA để bắt stager / loader dị thường)
    pe_anomalies = analyze_pe_heuristics(payload_path)
    for a in pe_anomalies:
        rec = {
            "rule": a["rule"],
            "file": "PE_Static_Analysis",
            "score": a["score"],
            "identifiers": a["identifiers"]
        }
        if a["category"] == "ALERT":
            alert_matches.append(rec)
        else:
            warning_matches.append(rec)

    elapsed = time.time() - start_time
    print("\n" + "=" * 72)

    # Hiển thị phát hiện ALERT (Chữ ký mã độc xác thực)
    if alert_matches:
        print("[!] PHÁT HIỆN CHỮ KÝ MÃ ĐỘC (ALERT - HIGH CONFIDENCE):")
        for m in alert_matches:
            print(f"  ▶ [MALWARE] {m['rule']} (Trọng số: {m['score']}/100)")
            print(f"    ├─ Nguồn       : {m['file']}")
            if m["identifiers"]:
                print(f"    └─ Dấu vết     : {', '.join(m['identifiers'])}")
        print()

    # Hiển thị phát hiện WARNING (Kỹ thuật lẩn tránh / Dị thường)
    if warning_matches:
        print("[?] DẤU HIỆU KHẢ NGHI (WARNING - HEURISTICS):")
        for m in warning_matches:
            print(f"  ▷ [SUSPICIOUS] {m['rule']} (Trọng số: {m['score']}/100)")
            print(f"    ├─ Nguồn       : {m['file']}")
            if m["identifiers"]:
                print(f"    └─ Dấu vết     : {', '.join(m['identifiers'])}")
        print()

    # Hiển thị NOTICE (Thông tin định dạng, bỏ qua tính điểm)
    if notice_matches:
        unique_notice = sorted(list(set(m["rule"] for m in notice_matches)))
        print(f"[*] Nhận diện cấu trúc / Compiler / Format (NOTICE - Bỏ qua tính điểm):")
        print(f"    └─ {', '.join(unique_notice)}\n")

    # MÔ HÌNH TÍNH ĐỘ TIN CẬY (Confidence Calculation)
    # - Nếu có ít nhất 1 ALERT (Malware rule): Độ tin cậy tính từ max alert + lũy tích.
    # - Nếu chỉ có WARNING: Độ tin cậy bị chặn dưới 50% để tránh False Positive.
    # - Nếu chỉ có NOTICE: Độ tin cậy mã độc = 0%.
    if alert_matches:
        # Có rule mã độc trực tiếp
        max_alert = max(m["score"] for m in alert_matches)
        bonus = min(15.0, (len(alert_matches) - 1) * 5.0 + len(warning_matches) * 2.0)
        confidence = min(99.9, max_alert + bonus)
    elif warning_matches:
        # Chỉ có dấu hiệu khả nghi (Evasion / Anti-debug)
        confidence = min(45.0, 20.0 + len(warning_matches) * 5.0)
    else:
        confidence = 0.0

    is_malware = confidence >= threshold

    print("=" * 72)
    print(f"[*] THỐNG KÊ QUÉT HOÀN TẤT ({elapsed:.2f} giây):")
    print(f"    ├─ File YARA hợp lệ        : {compiled_count}/{total_rules}")
    print(f"    ├─ Chữ ký mã độc (ALERT)   : {len(alert_matches)}")
    print(f"    ├─ Dấu hiệu nghi vấn (WARN): {len(warning_matches)}")
    print(f"    ├─ Khớp định dạng (NOTICE) : {len(notice_matches)}")
    print(f"    ├─ ĐỘ TIN CẬY MÃ ĐỘC       : {confidence:.2f}%")
    print("=" * 72)

    if is_malware:
        print(f"\n>>> QUYẾT ĐỊNH: YES (Là file mã độc)")
        print(f">>> Độ tin cậy: {confidence:.2f}%\n")
    else:
        print(f"\n>>> QUYẾT ĐỊNH: NO (Không phải file mã độc)")
        print(f">>> Độ tin cậy: {100.0 - confidence:.2f}% là file an toàn\n")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Cách dùng:")
        print("  python3 yara_scan_all.py <payload> <thư_mục_rules> [ngưỡng_%]")
        sys.exit(1)

    t = float(sys.argv[3]) if len(sys.argv) > 3 else 50.0
    scan_file(sys.argv[1], sys.argv[2], threshold=t)
