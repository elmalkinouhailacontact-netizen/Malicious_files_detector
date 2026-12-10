import pefile
from pathlib import Path

file_path = "data/git-bash.exe"
# Check for real file type
def is_valid_file(file_path):
    path_obj = Path(file_path)

    if not path_obj.is_file():
        return None
    return path_obj



# Sections & Permissions
def is_valid_PE_file(file_path):
    path_obj = is_valid_file(file_path)
    if not path_obj:
        return None

    # is file a valid PE
    try:
        return pefile.PE(path_obj)
    except (pefile.PEFormatError, OSError):
        return None


def check_wx_sections(file_path):

    write_flag = 0x80000000
    execute_flag = 0x20000000

    pe_file = is_valid_PE_file(file_path)
    suspecious_sections = []
    if pe_file:
        for section in pe_file.sections:
            chars = section.Characteristics
            has_execute = chars & execute_flag
            has_write = chars & write_flag


            if has_execute and has_write:
                # section.Name.decode(errors="ignore").strip("\x00")
                name = section.Name
                suspecious_sections.append(name)

    return suspecious_sections

