/* Deterministic scan candidates for the same selection hook as events.c. */
#include <stdbool.h>
#include <assert.h>
#include <string.h>
#include <stdio.h>
#include <stdint.h>
#define CONFIG_IEEE80211R 1
#define CONFIG_DRIVER_ATH9KMAC 1
#define os_memcmp memcmp
#define os_strcmp strcmp
#define WPA_COMPLETED 9
#define WLAN_EID_MOBILITY_DOMAIN 54
#define WLAN_EID_RSN 48
#define ETH_ALEN 6
#define RSN_FT_CAPAB_FT_OVER_DS 1
typedef uint8_t u8;
struct driver {const char *name;};
struct wpa_bss {u8 bssid[6], ssid[32], md[5], rsn[4];int ssid_len, freq;};
struct wpa_ssid {const char *bgscan;};
struct wpa_supplicant {
    int wpa_state,disconnected,key_mgmt,assoc_freq,pairwise_cipher;
    const struct driver *driver;
    struct wpa_bss *current_bss;
    struct wpa_ssid *current_ssid;
    u8 bssid[6];
    void *wpa,*drv_priv;
};
struct wpa_ie_data {int key_mgmt,pairwise_cipher;};
static int ready=1, requests, accepted=1, scans;
static int wpa_supplicant_fast_associate(void *s){assert(s);return -1;}
static void wpa_supplicant_req_scan(void *s,int a,int b){assert(s&&!a&&!b);++scans;}
static int wpa_key_mgmt_ft(int akm){return akm==4;}
static const u8 *wpa_bss_get_ie(struct wpa_bss *b,int id){return id==54?b->md:b->rsn;}
static int wpa_parse_wpa_ie(const u8 *p,int n,struct wpa_ie_data *ie){
    if(n!=4)return -1;
    ie->key_mgmt=p[2];ie->pairwise_cipher=p[3];return 0;
}
static int wpa_ft_start_over_ds(void *w,const u8 *to,const u8 *md,bool force){
    assert(!w&&to[5]==2&&md[4]==1&&!force);++requests;return 0;
}
#include "../Supplicant/ath9k_ft.inc"
int ath9k_ft_ready(void *p,const u8 *from){assert(!p&&from[5]==1);return ready;}
int ath9k_ft_pending(void *p,const u8 *to){assert(!p&&to[5]==2);return accepted;}
int main(void){
    struct driver d={"ath9kmac"};
    struct wpa_ssid ssid={"simple:30:-67:120"};
    struct wpa_bss a={.ssid={'A'},.ssid_len=1,.md={54,3,1,2,1},.rsn={48,2,4,8},.freq=2412};
    struct wpa_bss b=a;
    a.bssid[5]=1;b.bssid[5]=2;
    struct wpa_supplicant s={.driver=&d,.current_ssid=&ssid,.current_bss=&a,
        .key_mgmt=4,.pairwise_cipher=8,.wpa_state=9,.assoc_freq=2412};
    s.bssid[5]=1;
    assert(ath9k_auto_ds(&s,&b,&ssid)&&requests==1);
    ready=2;assert(ath9k_auto_ds(&s,&b,&ssid)&&requests==1);
    ready=0;assert(!ath9k_auto_ds(&s,&b,&ssid));
    ready=1;b.md[4]=0;assert(!ath9k_auto_ds(&s,&b,&ssid));
    b.md[4]=1;b.md[2]=5;assert(!ath9k_auto_ds(&s,&b,&ssid));
    b.md[2]=1;b.rsn[2]=1;assert(!ath9k_auto_ds(&s,&b,&ssid));
    b.rsn[2]=4;b.rsn[3]=2;assert(!ath9k_auto_ds(&s,&b,&ssid));
    b.rsn[3]=8;b.freq=5260;assert(!ath9k_auto_ds(&s,&b,&ssid));
    b.freq=2437;b.ssid[0]='B';assert(!ath9k_auto_ds(&s,&b,&ssid));
    b.ssid[0]='A';ssid.bgscan=NULL;assert(!ath9k_auto_ds(&s,&b,&ssid)&&requests==1);
    ssid.bgscan="simple";accepted=0;assert(!ath9k_auto_ds(&s,&b,&ssid)&&requests==2);
    ath9k_ft_fallback(&s);s.disconnected=1;ath9k_ft_fallback(&s);assert(scans==1);
    puts("Automatic FT: opt-in, selected ESS, mobility domain, security, DFS exclusion, duplicate and fallback passed");
}
