#!/usr/bin/env python3
from pathlib import Path
import sys
root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root / "Supplicant"))
from registration import register_driver_table

upstream = (root / "Vendor/wpa_supplicant/src/drivers/drivers.c").read_text()
for source in (upstream, upstream.replace("wpa_drivers[] =\n{", "wpa_drivers[] = {")):
    # This is the literal replacement used by 0.1.5: it silently misses the
    # actual two-line declaration in bundled upstream 2.12.
    if "wpa_drivers[] =\n{" in source:
        assert "&wpa_driver_ath9kmac_ops," not in source.replace(
            "const struct wpa_driver_ops *const wpa_drivers[] = {",
            "const struct wpa_driver_ops *const wpa_drivers[] = {\n &wpa_driver_ath9kmac_ops,")
    registered = register_driver_table(source)
    assert registered.count("&wpa_driver_ath9kmac_ops,") == 1
    assert registered.count("extern const struct wpa_driver_ops wpa_driver_ath9kmac_ops;") == 1
    assert register_driver_table(registered) == registered

for source in ("unrecognized declaration", upstream.replace("wpa_drivers[]", "renamed_drivers[]"),
               register_driver_table(upstream).replace(" &wpa_driver_ath9kmac_ops,", " &wpa_driver_ath9kmac_ops,\n &wpa_driver_ath9kmac_ops,")):
    try:
        register_driver_table(source)
    except ValueError:
        pass
    else:
        raise AssertionError("Unrecognized/duplicate registration must stop the build")
print("Supplicant registration: actual upstream 2.12 layout, inline brace, idempotence and unknown/duplicate declaration rejection passed")
