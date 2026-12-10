
import sys
from pathlib import Path
import pandas as pd
import re

sys.path.append(str(Path.cwd()))
import pefile

from problemSolvingAgent import magic_bytes

target_file = "data/git-bash.exe"

def extract_ml_features(file_path):

    if not Path(file_path).is_file():
        print("not a file")
        return None

    if magic_bytes(file_path) != "exe":
        print("not an exe file")
        return None


    #get headers
    pe = pefile.PE(file_path)
    fh = pe.FILE_HEADER
    oh = pe.OPTIONAL_HEADER
    dirs = oh.DATA_DIRECTORY

    with open(file_path, 'rb') as f:
        content = f.read()
    
    #extract features
    BTC_PATTERN = rb"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b"
    has_bitcoin = 1 if re.search(BTC_PATTERN, content) else 0

    features = [
        fh.Machine,
        dirs[6].Size,
        dirs[6].VirtualAddress,
        oh.MajorImageVersion,            
        oh.MajorOperatingSystemVersion,  
        dirs[0].VirtualAddress,          
        dirs[0].Size,                    
        dirs[12].VirtualAddress,               
        oh.MinorLinkerVersion,           
        oh.MajorLinkerVersion,         
        fh.NumberOfSections,             
        oh.SizeOfStackReserve,           
        oh.DllCharacteristics,  
        dirs[2].Size,
        has_bitcoin                    
    ]

    # print(features_df.shape)

    return pd.DataFrame([features])

# print(extract_ml_features(target_file))
