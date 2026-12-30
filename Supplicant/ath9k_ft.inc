/* SPDX-License-Identifier: BSD-3-Clause
 * Called only after normal wpa_supplicant network selection and hysteresis.
 * The driver owns the timeout and stores no pointers into the scan cache. */
#if defined(CONFIG_IEEE80211R) && defined(CONFIG_DRIVER_ATH9KMAC)
#include "../src/Shared/Ath9kChannels.h"
int ath9k_ft_ready(void *priv, const u8 *source);
int ath9k_ft_pending(void *priv, const u8 *target);
void ath9k_ft_fallback(void *ctx);
void ath9k_ft_fallback(void *ctx)
{
    struct wpa_supplicant *s = ctx;
    if (s->wpa_state == WPA_COMPLETED && s->current_ssid && !s->disconnected &&
        wpa_supplicant_fast_associate(s) < 0)
        wpa_supplicant_req_scan(s, 0, 0);
}

static int ath9k_auto_ds(struct wpa_supplicant *s, struct wpa_bss *b,
                         struct wpa_ssid *ssid)
{
    const u8 *home, *target, *rsn;
    struct wpa_ie_data ie;
    int ready;
    if (!s->driver || os_strcmp(s->driver->name, "ath9kmac") ||
        s->wpa_state != WPA_COMPLETED || !s->current_bss || !ssid ||
        s->current_ssid != ssid || !ssid->bgscan || !ssid->bgscan[0] ||
        !wpa_key_mgmt_ft(s->key_mgmt) || !b || !b->ssid_len ||
        !os_memcmp(b->bssid,s->bssid,ETH_ALEN) ||
        b->ssid_len != s->current_bss->ssid_len ||
        os_memcmp(b->ssid,s->current_bss->ssid,b->ssid_len) ||
        !Ath9kChannelFromFrequency(b->freq) ||
        Ath9kChannelIsDFS(Ath9kChannelFromFrequency(b->freq)) ||
        Ath9kChannelIsDFS(Ath9kChannelFromFrequency(s->assoc_freq))) return 0;
    ready = ath9k_ft_ready(s->drv_priv,s->bssid);
    if (ready != 1) return ready == 2;
    home = wpa_bss_get_ie(s->current_bss, WLAN_EID_MOBILITY_DOMAIN);
    target = wpa_bss_get_ie(b, WLAN_EID_MOBILITY_DOMAIN);
    rsn = wpa_bss_get_ie(b, WLAN_EID_RSN);
    if (!home || !target || home[1]!=3 || target[1]!=3 ||
        os_memcmp(home+2,target+2,2) ||
        !(home[4]&target[4]&RSN_FT_CAPAB_FT_OVER_DS) || !rsn ||
        wpa_parse_wpa_ie(rsn,2+rsn[1],&ie) ||
        !(ie.key_mgmt & s->key_mgmt) || !(ie.pairwise_cipher & s->pairwise_cipher))
        return 0;
    if (wpa_ft_start_over_ds(s->wpa,b->bssid,target,false)) return 0;
    return ath9k_ft_pending(s->drv_priv,b->bssid);
}
#endif
