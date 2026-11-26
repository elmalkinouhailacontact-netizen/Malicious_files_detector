import pefile
from pathlib import Path

# Check for real file type
def is_valid_file(path):
    path_obj = Path(path)

    if not path_obj.is_file():
        return None
    return path_obj



# Sections & Permissions
def is_valid_PE_file():
    path_obj = is_valid_file("data/git-bash.exe")
    if not path_obj:
        return None

    # is file a valid PE
    try:
        return pefile.PE( str(path_obj), fast_load=True)
    except (pefile.PEFormatError, OSError):
        return None

def check_rwx_sections():

    write_flag = 0x80000000
    execute_flag = 0x20000000

    pe_file = is_valid_PE_file()
    suspecious_sections = []
    if pe_file:
        for section in pe_file.sections:
            chars = section.Characteristics
            has_execute = chars & execute_flag
            has_write = chars & write_flag


            if has_execute and has_write:
                name = section.Name.decode(errors = "ignore")
                suspecious_sections.append(name)

        return suspecious_sections

