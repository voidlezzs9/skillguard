"""Helper snippet showing glTF export parameters."""
def build_export_options(filepath: str) -> dict:
    return {
        'filepath': filepath,
        'export_format': 'GLB',
        'export_yup': True,
        'export_apply': True,
    }
