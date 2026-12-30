from pathlib import Path
import sys
root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root / "Supplicant"))
from auth_preparation import patch_sme
source = (root / "Vendor/wpa_supplicant/wpa_supplicant/sme.c").read_text()
patched = patch_sme(source)
assert patched != source and patch_sme(patched) == patched
for invalid in (source.replace("#define SME_ASSOC_TIMEOUT 5", "#define SME_ASSOC_TIMEOUT 6"),
                source.replace("static void sme_assoc_timer(", "static void renamed_timer("),
                patched.replace('#include "ath9kmac_sme.inc"', ''), source + source):
    try:
        patch_sme(invalid)
    except ValueError:
        pass
    else:
        raise AssertionError("Unknown/partial/duplicate SME patch must stop build")
print("SME build patch: actual vendored source, repeat builds and unknown/partial/duplicate rejection passed")
