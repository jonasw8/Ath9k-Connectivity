/* Ath9kMac asynchronous RF/IQ preparation. Included after sme_auth_timer().
 * SPDX-License-Identifier: BSD-3-Clause */
#ifdef CONFIG_DRIVER_ATH9KMAC
#include "Ath9kAdvancedABI.h"
#endif

static void sme_ath9kmac_arm_auth_timer(struct wpa_supplicant *wpa_s)
{
	unsigned int seconds = SME_AUTH_TIMEOUT;
#ifdef CONFIG_DRIVER_ATH9KMAC
	if (wpa_s->driver && os_strcmp(wpa_s->driver->name, "ath9kmac") == 0)
		seconds = ATH9K_ADV_AUTH_PREPARATION_SECONDS;
#endif
	eloop_cancel_timeout(sme_auth_timer, wpa_s, NULL);
	eloop_register_timeout(seconds, 0, sme_auth_timer, wpa_s, NULL);
}

#ifdef CONFIG_DRIVER_ATH9KMAC
/* The kext emits Ready only after current-channel IQ and TX configuration,
 * when it queues this Authentication frame. It is not an AP response or a
 * successful handshake. Start the ordinary peer-response timeout here. */
void sme_ath9kmac_auth_ready(void *ctx, int sae)
{
	struct wpa_supplicant *wpa_s = ctx;
	if (!wpa_s || !wpa_s->driver ||
	    os_strcmp(wpa_s->driver->name, "ath9kmac") != 0 ||
	    wpa_s->wpa_state != WPA_AUTHENTICATING)
		return;
	eloop_cancel_timeout(sme_auth_timer, wpa_s, NULL);
	/* Three SAE transmissions, 2 seconds apart, plus final response/margin.
	 * Only the first Ready arms this budget. Retries never extend it. */
	eloop_register_timeout(sae ? 7 : SME_AUTH_TIMEOUT, 0,
			       sme_auth_timer, wpa_s, NULL);
}
#endif
