"""Install the bounded Ath9kMac RF-preparation timer into the build copy."""


def patch_sme(source):
    declaration = "static void sme_ath9kmac_arm_auth_timer(struct wpa_supplicant *wpa_s);"
    include = '#include "ath9kmac_sme.inc"'
    original = ("\teloop_register_timeout(SME_AUTH_TIMEOUT, 0, sme_auth_timer, wpa_s,\n"
                "\t\t\t       NULL);")
    replacement = "\tsme_ath9kmac_arm_auth_timer(wpa_s);"
    if declaration in source or include in source:
        if (source.count(declaration) != 1 or source.count(include) != 1 or
                source.count(replacement) != 1 or original in source):
            raise ValueError("Incomplete or duplicated Ath9kMac SME timer extension")
        return source
    anchor = "#define SME_ASSOC_TIMEOUT 5\n"
    after_timer = "\n\nstatic void sme_assoc_timer(void *eloop_ctx, void *timeout_ctx)\n{"
    for text in (anchor, after_timer, original):
        if source.count(text) != 1:
            raise ValueError("Cannot uniquely locate upstream SME authentication timer")
    source = source.replace(anchor, anchor + declaration + "\n", 1)
    source = source.replace(original, replacement, 1)
    return source.replace(after_timer, "\n\n" + include + after_timer, 1)
