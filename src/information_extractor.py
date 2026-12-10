from pathlib import Path
import hashlib
import requests
import filetype

import sys
sys.path.append(str(Path(__file__).parent.parent))


#Analyse statique

#Extraction des données d'analyse
    

def extract_file_info(chemain="data/exercices_ch1-2.pdf.exe"):
    file_info = {
    "name": "",
    "extension": "",
    "suffixes": "",
    "size": "",
    "hash": "",
    "signature": ""
}
    #Hash du fichier
    sha256 = hashlib.sha256()
        
    with open(chemain, "rb") as f:
        while True:
            ligne = f.read(4096)
            
            if not ligne:
                break
            
            sha256.update(ligne)

    file_path = Path(chemain)
    file_info['name'] =  file_path.name
    file_info['extension'] = file_path.suffix
    file_info['suffixes'] = file_path.suffixes # -- List of extensions
    file_info['size'] = file_path.stat().st_size
    file_info['hash'] = sha256.hexdigest()
    file_info["signature"] = magic_bytes(chemain)
    return file_info 

# hash="07c44729e2c570b37db695323249474831f5861d45318bf49ccf5d2f5c8ea1cd"
def check_hash(hash, api_key="fe5e2a094c3205124876a2f62b0eb6adc25ddda2566ec0ac"):
    url = "https://mb-api.abuse.ch/api/v1/"

    headers = {"Auth-key": api_key}
    data = {
        "query": "get_info",
        "hash": hash
    }
    response = requests.post(url, headers=headers, data=data)
    
    if response.status_code != 200:
        return f"Http status code: {requests.status_code}, {response}"
    
    return response.json()

# print(check_hash())  
# test check hash
# check_hash("fe5e2a094c3205124876a2f62b0eb6adc25ddda2566ec0ac")

#Double extension check
danger_extensions = {".exe", ".bat", ".cmd", ".scr", ".vbs", ".js", ".ps1", ".msi"}
camouflage_extensions = {".pdf", ".docx", ".xlsx", ".txt", ".jpg", ".png", ".mp4", ".zip"}
def double_extension():
    suffixes = [s.lower() for s in extract_file_info().get('suffixes', [])]

    if len(suffixes) >= 2:
        extension_reel = suffixes[-1]
        secondary_extension = suffixes[-2]

    if extension_reel in danger_extensions and secondary_extension in camouflage_extensions:
        return True
    
    return False

#Reads the magic bytes to detect the real file extension
def magic_bytes(file_path):
    kind = filetype.guess(file_path)
    if kind is None:
        return "UKNOWN"
    return kind.extension
    

