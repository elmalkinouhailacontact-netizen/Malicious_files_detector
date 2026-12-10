from pathlib import Path

from information_extractor import extract_file_info, check_hash
from pe_analyzer import check_wx_sections

danger_extensions = {".exe", ".bat", ".cmd", ".scr", ".vbs", ".js", ".ps1", ".msi"}
suspicious_extension = {".pdf", ".docx", ".xlsx", ".txt", ".jpg", ".png", ".mp4", ".zip"}

SUSPICIOUS_INDICATORS = [
    "KNOWN_MALWARE_HASH",
    "DOUBLE_EXTENSION",
    "FAKE_EXTENSION",
    "TYPE_MISMATCH",
    "SMALL_EXECUTABLE",
]

file_path = Path("data/git-bash.exe")

# Graph Builder
def graph_builder(file_path, api_key):
    info = extract_file_info(file_path)
    graph = {
        info['name']: ["general_info", "wx_sections"],
        "general_info" : [],
        "wx_sections": []
    }
    if info["signature"] != "exe":
        graph["general_info"].append("File type not supported")

    if info["signature"] != "UNKNOWN" and info["signature"] != info["extension"].lstrip("."):
        if not (info["signature"] == "exe" and info["extension"].lstrip(".") == "dll"):
            graph['general_info'].append('TYPE_MISMATCH')
    
    
    if info["signature"] == "exe" and info["extension"] in suspicious_extension:
        graph["general_info"].append("FAKE_EXTENSION")
    
    if (info["extension"] in danger_extensions or info["signature"] == "exe") and info["size"] < 10_000:
        graph["general_info"].append("SMALL_EXECUTABLE")

    if api_key:
        res = check_hash(info["hash"], api_key)
        if res.get("query_status") == "ok":
            graph["general_info"].append("KNOWN_MALWARE_HASH")


    if info["signature"] == "exe":
        suspecious_sections = check_wx_sections(file_path)
        for section in suspecious_sections:
            graph["wx_sections"].append(section)

    return graph

def bfs_traverse(file_path, api_key="fe5e2a094c3205124876a2f62b0eb6adc25ddda2566ec0ac"):
    graph = graph_builder(file_path, api_key)
    start_node = Path(file_path).name

    queue = [start_node]
    visited = [start_node]

    general_flags = False
    wx_permissions = False

    rapport = []

    while len(queue) > 0:
        current = queue.pop(0)
        neighbors = graph.get(current, [])

        if current in SUSPICIOUS_INDICATORS:
            general_flags = True
            rapport.append(f"Suspecious indicator found: {current}")

        if current == "wx_sections":
            if len(neighbors) > 0:
                wx_permissions = True
                rapport.append(f"Write and Execute permissions found in sections: {neighbors}")
            continue

        for neighbor in neighbors:
            if neighbor not in visited:
                visited.append(neighbor)
                queue.append(neighbor)

    return rapport

rapport = bfs_traverse("data/exercices_ch1-2.pdf.exe")
if rapport:
    print("Security Alert !")
    for r in rapport:
        print(" -", r)
else:
    print("No Scurity Alert has been found")