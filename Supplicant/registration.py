"""Register the custom backend without depending on upstream brace layout."""
import re


def register_driver_table(source):
    declaration = "extern const struct wpa_driver_ops wpa_driver_ath9kmac_ops;"
    if declaration not in source:
        include = '#include "driver.h"'
        if source.count(include) != 1:
            raise ValueError("Cannot locate the upstream driver.h include")
        source = source.replace(include, include + "\n" + declaration, 1)
    tables = list(re.finditer(
        r"\bconst\s+struct\s+wpa_driver_ops\s*\*\s*const\s+wpa_drivers\s*\[\s*\]\s*=\s*\{(.*?)\n[ \t]*\};",
        source, re.S))
    if len(tables) != 1:
        raise ValueError("Cannot uniquely locate the upstream wpa_drivers table")
    table = tables[0]
    body = table.group(1)
    entries = re.findall(r"&\s*wpa_driver_ath9kmac_ops\s*,", body)
    if len(entries) > 1:
        raise ValueError("Duplicate Ath9kMac driver registration")
    if not entries:
        source = source[:table.start(1)] + "\n &wpa_driver_ath9kmac_ops," + source[table.start(1):]
    return source
