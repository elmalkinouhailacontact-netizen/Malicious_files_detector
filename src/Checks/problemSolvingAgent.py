from pathlib import Path
import hashlib
import requests
import filetype
import pe_analyzer

#Analyse statique

#Extraction des données d'analyse
    
chemain = "data/exercices_ch1-2.pdf.exe"
file_info = {
    "name": "",
    "extension": "",
    "suffixes": [],
    "size": "",
    "hash": "",
    "signature": ""
}

file_path = Path(chemain)
file_info['name'] =  file_path.name
file_info['extension'] = file_path.suffix
file_info['suffixes'] = file_path.suffixes # -- List of extensions
file_info['size'] = file_path.stat().st_size


#Hash du fichier
def hash_file(chemain):
    sha256 = hashlib.sha256()
    
    with open(chemain, "rb") as f:
        while True:
            ligne = f.read(4096)
            
            if not ligne:
                break
            
            sha256.update(ligne)
            
    return sha256.hexdigest()


def check_hash(api_key):
    url = "https://mb-api.abuse.ch/api/v1/"

    headers = {"Auth-key": api_key.strip()}
    data = {
        "query": "get_info",
        "hash": "5bcc0f223ddd0e0858fe38c862fe82c5425d61b99881a8b8d5bf1d80be728fbe"
    }
    response = requests.post(url, headers=headers, data=data)
    result = response.json()

    try:
        if requests.status_codes != 200:
            print(f"Http status code: {requests.status_codes}")
    except requests.RequestException as e:
        print("Request failed") 
        return None
# test check hash
check_hash("fe5e2a094c3205124876a2f62b0eb6adc25ddda2566ec0ac")


#Double extension check
danger_extensions = {".exe", ".bat", ".cmd", ".scr", ".vbs", ".js", ".ps1", ".msi"}
camouflage_extensions = {".pdf", ".docx", ".xlsx", ".txt", ".jpg", ".png", ".mp4", ".zip"}
def double_extension():
    suffixes = [s.lower() for s in file_info['suffixes']]
    print(suffixes)

    if len(suffixes) >= 2:
        extension_reel = suffixes[-1]
        secondary_extension = suffixes[-2]

    if extension_reel in danger_extensions and secondary_extension in camouflage_extensions:
        return True
    
    return False

#Reads the magic bytes to detect the real file extension
def magic_bytes():
    kind = filetype.guess(file_path)
    if kind is None:
        return "UKNOWN"
    return kind.extension
    

#Analyse heuristique
def heuristic_analysis():
    risk_score = 0
    reasons = []

    #Double Extension chechk
    if double_extension():
        risk_score += 30
        reasons.append(f'Double extension detected: {file_info['name']}')

    #Small suspicious executable program
    if file_info['extension'].lower() in danger_extensions and file_info['size'] < 10_000:
        risk_score += 20
        reasons.append(f'Tiny executable file {file_info['size']} bytes')

    #Checking for Suspecious Permissions of sections in a PE file
    sections = pe_analyzer.check_rwx_sections()
    if sections:
        risk_score += 40
        reasons.append(f'A section has wx permission: {sections}')
    
    return risk_score, reasons


