#pragma once
#include <stddef.h>

/* 1 pins native WPA2 with CCMP unicast, 0 permits normal selection,
 * -1 rejects a group cipher the required authenticator cannot negotiate. */
static inline int Ath9kGroupRoute(int security,int groupTKIP,int externalRequired,int pmfRequired)
{
    if(!groupTKIP)return 0;
    return security==1&&!externalRequired&&!pmfRequired?1:-1;
}

/* The Xcode app and the upstream configuration-parser test use these exact
 * network options. Credential values are appended by the app. */
static inline const char *Ath9kSupplicantPolicy(int security, int requirePMF)
{
#define ATH9K_RSN "\nproto=RSN\npairwise=CCMP\ngroup=CCMP\ngroup_mgmt=AES-128-CMAC"
#define ATH9K_PSK "key_mgmt=WPA-PSK WPA-PSK-SHA256 FT-PSK" ATH9K_RSN
#define ATH9K_EAP "key_mgmt=WPA-EAP WPA-EAP-SHA256 FT-EAP" ATH9K_RSN
    switch (security) {
    case 0: return requirePMF ? NULL : "key_mgmt=NONE";
    case 1: return requirePMF ? ATH9K_PSK "\nieee80211w=2" : ATH9K_PSK "\nieee80211w=1";
    case 3: return "key_mgmt=SAE FT-SAE" ATH9K_RSN "\nsae_pwe=2\nieee80211w=2";
    case 4: return requirePMF ? ATH9K_EAP "\nieee80211w=2" : ATH9K_EAP "\nieee80211w=1";
    default: return NULL;
    }
#undef ATH9K_EAP
#undef ATH9K_PSK
#undef ATH9K_RSN
}
