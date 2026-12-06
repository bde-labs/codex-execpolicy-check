from pathlib import PurePosixPath, PureWindowsPath

def ascii_lower(raw: str) -> str:
    return raw.translate(str.maketrans('ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz'))

def executable_lookup_key(raw: str, windows: bool = False) -> str:
    if not windows:
        return raw
    raw = ascii_lower(raw)
    for suffix in ('.exe', '.cmd', '.bat', '.com'):
        if raw.endswith(suffix):
            return raw[:-len(suffix)]
    return raw

def is_valid_bare_executable_name(name: str, windows: bool = False) -> bool:
    return bool(name) and name not in ('.', '..') and '/' not in name and '\0' not in name and (not windows or ('\\' not in name and ':' not in name))

def is_absolute_executable_path(path: str, windows: bool = False) -> bool:
    return (PureWindowsPath if windows else PurePosixPath)(path).is_absolute()

def extract_path_basename(path: str, windows: bool = False) -> str:
    # Preserve a trailing '..' instead of normalizing it away.
    return path.replace('\\', '/').split('/')[-1] if windows else path.split('/')[-1]

def executable_path_lookup_key(path: str, windows: bool = False) -> str:
    return executable_lookup_key(extract_path_basename(path, windows), windows)
