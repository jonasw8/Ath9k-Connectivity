/* Actual backend + SME timer extension, with deterministic time/IOKit. */
#include "includes.h"
#include "common.h"
#include "eloop.h"
#include "driver.h"
#include <assert.h>
#ifndef DRIVER_UNDER_TEST
#define DRIVER_UNDER_TEST "../Supplicant/driver_ath9kmac.c"
#endif
struct wpa_supplicant { const struct wpa_driver_ops *driver; enum wpa_states wpa_state; };
static void sme_auth_timer(void *,void *);
#include DRIVER_UNDER_TEST
static unsigned fallback_count;
void ath9k_ft_fallback(void *ctx){(void)ctx;++fallback_count;}
#define SME_AUTH_TIMEOUT 5
#ifdef AUTH_BASELINE
static void sme_ath9kmac_arm_auth_timer(struct wpa_supplicant *wpa_s){
    eloop_register_timeout(SME_AUTH_TIMEOUT,0,sme_auth_timer,wpa_s,NULL);
}
void sme_ath9kmac_auth_ready(void *ctx,int sae){(void)ctx;(void)sae;}
#else
#include "../Supplicant/ath9kmac_sme.inc"
#endif
static u64 clock_ms,auth_deadline,retry_deadline;
static unsigned timeouts,disconnects,scan_events,auth_events,auth_calls,channel_events;
static int switched_frequency,switched_width;
static int link_up,scan_result;
static int expected_scan_results=-1,scan_aborted,last_disconnect_local;
static void *auth_context;
static Ath9kAdvancedReply queued;static Ath9kAdvancedRequest captured;
static struct ath9k_driver *live;
static struct wpa_driver_auth_params *ft_auth;
static struct wpa_driver_associate_params *ft_assoc;
static unsigned ft_callbacks;
int eloop_register_timeout(unsigned int sec,unsigned int usec,eloop_timeout_handler fn,void *ctx,void *other){
    (void)other;
    if(fn==sme_auth_timer){auth_deadline=clock_ms+(u64)sec*1000+usec/1000;auth_context=ctx;}
    if(fn==auth_retry)retry_deadline=clock_ms+(u64)sec*1000+usec/1000;
    return 0;
}
int eloop_cancel_timeout(eloop_timeout_handler fn,void *ctx,void *other){
    (void)other;if(fn==auth_retry){retry_deadline=0;return 1;}
    if(fn==sme_auth_timer&&ctx==auth_context){auth_deadline=0;return 1;}return 0;
}
void *os_zalloc(size_t n){return calloc(1,n);}
void forced_memzero(void *p,size_t n){volatile u8 *out=p;while(n--)*out++=0;}
int os_get_reltime(struct os_reltime *t){t->sec=clock_ms/1000;t->usec=(clock_ms%1000)*1000;return 0;}
void wpa_supplicant_event(void *ctx,enum wpa_event_type type,union wpa_event_data *event){
    (void)ctx;
    if(type==EVENT_RX_MGMT&&ft_auth){
        // Model the synchronous SME callback, including its local state
        // change and its immediately following reassociation request.
        assert(event->rx_mgmt.frame_len==40&&live->ftResponse&&!live->ftRequested);
        assert(!authenticate(live,ft_auth)&&(captured.flags&Ath9kAdvFTOverDS));
        assert(!associate(live,ft_assoc)&&live->ftDeferred&&captured.operation==Ath9kAdvAuthenticate);
        ++ft_callbacks;
    }
    if(type==EVENT_SCAN_RESULTS){
        ++scan_events;scan_aborted=event->scan_info.aborted;
        if(expected_scan_results>=0){
            struct wpa_scan_results *found=results(live);assert(found&&found->num==(size_t)expected_scan_results);
            if(found->num)assert(found->res[0]->freq==2437&&found->res[0]->bssid[5]==7);
            for(size_t i=0;i<found->num;++i)free(found->res[i]);
            free(found->res);free(found);
        }
    }
    if(type==EVENT_DISASSOC)last_disconnect_local=event->disassoc_info.locally_generated;
    if(type==EVENT_AUTH)++auth_events;
    if(type==EVENT_CH_SWITCH){++channel_events;switched_frequency=event->ch_switch.freq;switched_width=event->ch_switch.ch_width;}
}
void Ath9kAdvancedInit(Ath9kAdvancedRequest *q,unsigned op){memset(q,0,sizeof(*q));q->version=ATH9K_ADVANCED_ABI;q->size=sizeof(*q);q->operation=op;}
int Ath9kAdvancedOpen(Ath9kAdvancedClient *c,Ath9kAdvancedReply *r){
    memset(c,0,sizeof(*c));memset(r,0,sizeof(*r));c->connection=c->token=c->generation=c->association=1;r->mac[0]=2;return 0;
}
void Ath9kAdvancedClose(Ath9kAdvancedClient *c){memset(c,0,sizeof(*c));}
static bool dual_band;
static u32 mockCaps;
int Ath9kAdvancedReadChannelPlan(Ath9kAdvancedClient *c,Ath9kChannelPlan *plan){
    (void)c;
    assert(dual_band);
    memset(plan,0,sizeof(*plan));
    plan->rxMask=ATH9K_CHANNEL_MASK_2GHZ|Ath9kChannelBit(52)|Ath9kChannelBit(149);
    plan->txMask=ATH9K_CHANNEL_MASK_2GHZ|Ath9kChannelBit(149);
    plan->bandCapabilities=Ath9kBand2GHzHT20|Ath9kBand5GHzHT20|Ath9kBand5GHzHT40;
    return 0;
}
int Ath9kAdvancedCall(Ath9kAdvancedClient *c,Ath9kAdvancedRequest *q,Ath9kAdvancedReply *r){
    memset(r,0,sizeof(*r));r->association=c->association;r->generation=c->generation;r->token=c->token;
    r->phase=Ath9kConnecting;r->channel=1;r->security=Ath9kSecuritySAE;r->linkUp=link_up;
    r->eventSerial=100;r->rxChannelMask=0x1fff;
    r->capabilities=mockCaps;
    if(dual_band)r->capabilities|=Ath9kCap5GHz;
    const u8 ap[6]={2,3,4,5,6,7};memcpy(r->bssid,ap,6);
    if(q->operation==Ath9kAdvEvent){*r=queued;memset(&queued,0,sizeof(queued));}
    if(q->operation==Ath9kAdvDisconnect){++disconnects;captured=*q;}
    if(q->operation==Ath9kAdvScan){captured=*q;return scan_result;}
    if(q->operation==Ath9kAdvAuthenticate||q->operation==Ath9kAdvAssociate)captured=*q;
    if(q->operation==Ath9kAdvAuthenticate)++auth_calls;
    return 0;
}
static void sme_auth_timer(void *ctx,void *unused){
    (void)unused;struct wpa_supplicant *s=ctx;
    if(s->wpa_state==WPA_AUTHENTICATING){++timeouts;s->wpa_state=WPA_DISCONNECTED;(void)deauth(live,NULL,3);}
}
static void advance(u64 now){
    clock_ms=now;if(retry_deadline&&now>=retry_deadline){retry_deadline=0;auth_retry(live,NULL);}
    if(auth_deadline&&now>=auth_deadline){auth_deadline=0;sme_auth_timer(auth_context,NULL);}
}
static void ready_event(struct ath9k_driver *d,u32 association){
    queued.cookie=d->pendingAuth.cookie;queued.eventType=Ath9kEventReady;queued.association=association;queued.generation=d->client.generation;poll_events(d,NULL);
}
static void request(struct wpa_supplicant *ctx,struct ath9k_driver *d,unsigned transaction){
    static const u8 ap[6]={2,3,4,5,6,7},name[3]={'A','P','1'};
    u8 body[8]={0};WPA_PUT_LE16(body,transaction);WPA_PUT_LE16(body+2,transaction==1?126:0);
    struct wpa_driver_auth_params p;memset(&p,0,sizeof(p));p.bssid=ap;p.ssid=name;p.ssid_len=3;p.freq=2412;
    p.auth_alg=WPA_AUTH_ALG_SAE;p.auth_data=body;p.auth_data_len=sizeof(body);ctx->wpa_state=WPA_AUTHENTICATING;
    assert(!authenticate(d,&p));sme_ath9kmac_arm_auth_timer(ctx);
}

static void reconnect_scan(struct ath9k_driver *d){
    queued.phase=Ath9kConnected;queued.linkUp=1;
    poll_events(d,NULL);assert(d->lastConnectedChannel==6); // after CSA
    queued.eventType=Ath9kEventDisconnected;queued.association=d->client.association;
    queued.eventFlags=WLAN_REASON_DISASSOC_DUE_TO_INACTIVITY;
    poll_events(d,NULL);assert(last_disconnect_local&&d->initialScanChannel==6&&!d->lastConnectedChannel);

    struct wpa_driver_scan_params request={0};
    scan_result=-1;assert(scan(d,&request)&&d->initialScanChannel==6);
    scan_result=0;assert(!scan(d,&request)&&captured.scanChannelMask==(1U<<5)&&!d->initialScanChannel);
    Ath9kAdvancedReply bss={0};bss.dataLength=36;bss.channel=6;bss.eventSerial=100;
    memcpy(bss.data+16,d->bssid,6);
    bss.data[21]^=2;remember_bss(d,&bss); // queued before acceptance
    bss.channel=11;bss.eventSerial=101;remember_bss(d,&bss); // outside the requested mask
    bss.channel=6;bss.eventSerial=99;bss.data[21]^=4;remember_bss(d,&bss); // stale in-mask
    bss.eventSerial=102;memcpy(bss.data+16,d->bssid,6);remember_bss(d,&bss);
    const unsigned seen=scan_events;
    expected_scan_results=1;queued.eventType=Ath9kEventScanDone;poll_events(d,NULL);
    assert(scan_events==seen+1&&!scan_aborted);
    expected_scan_results=-1;

    assert(!scan(d,&request)&&!captured.scanChannelMask); // fallback
    assert(!abort_scan(d,0));
    queued.eventType=Ath9kEventScanDone;poll_events(d,NULL);assert(scan_aborted);
}
static void hidden_ssid_cache(void){
    struct ath9k_driver *d=calloc(1,sizeof(*d));
    assert(d);
    Ath9kAdvancedReply bss={0};
    clock_ms=1000;
    bss.channel=1;bss.data[16]=2;bss.data[21]=8;
    const u8 named[]={0,3,'A','P','1',1,1,0x82};
    memcpy(bss.data+36,named,sizeof(named));bss.dataLength=36+sizeof(named);
    remember_bss(d,&bss);assert(d->count==1);
    const u8 hidden[]={0,0,1,1,0x8c};
    memcpy(bss.data+36,hidden,sizeof(hidden));bss.dataLength=36+sizeof(hidden);
    clock_ms=30000;
    remember_bss(d,&bss);
    const u8 *ies=(const u8 *)(d->bss[0]+1);
    assert(ies[1]==3&&!memcmp(ies+2,"AP1",3)&&ies[7]==0x8c);
    clock_ms=32000;
    remember_bss(d,&bss);
    assert(bss_ssid((const u8 *)(d->bss[0]+1),d->bss[0]->ie_len)[1]==0);
    bss.channel=1;
    memcpy(bss.data+36,named,sizeof(named));bss.dataLength=36+sizeof(named);
    remember_bss(d,&bss);
    bss.channel=2;
    memcpy(bss.data+36,hidden,sizeof(hidden));bss.dataLength=36+sizeof(hidden);
    remember_bss(d,&bss);
    assert(bss_ssid((const u8 *)(d->bss[0]+1),d->bss[0]->ie_len)[1]==0);
    free(d->bss[0]);
    free(d);
    clock_ms=0;
}

static void scan5GHz(void){
    struct wpa_supplicant ctx={&wpa_driver_ath9kmac_ops,WPA_DISCONNECTED};
    struct ath9k_driver *d=init(&ctx,"en4");
    assert(d);
    dual_band=true;
    int frequencies[]={5260,5745,5825,0};
    struct wpa_driver_scan_params params={0};
    params.freqs=frequencies;
    assert(!scan(d,&params));
    const u64 expected=Ath9kChannelBit(52)|Ath9kChannelBit(149);
    const u64 sent=((u64)captured.scanChannelMaskHigh<<32)|captured.scanChannelMask;
    assert(sent==expected&&d->scanChannels==expected&&(captured.flags&Ath9kAdvScanInclude5GHz));
    u16 count=0,flags=0;
    u8 dfs=0;
    struct hostapd_hw_modes *modes=hardware(d,&count,&flags,&dfs,NULL,0);
    assert(modes&&count==2&&modes[1].mode==HOSTAPD_MODE_IEEE80211A&&modes[1].num_rates==8);
    const struct hostapd_channel_data *channels=modes[1].channels;
    assert(channels[4].chan==52&&channels[4].freq==5260&&
           (channels[4].flag&(HOSTAPD_CHAN_NO_IR|HOSTAPD_CHAN_RADAR))==(HOSTAPD_CHAN_NO_IR|HOSTAPD_CHAN_RADAR));
    for(unsigned i=0;i<count;++i){free(modes[i].channels);free(modes[i].rates);}
    free(modes);
    deinit(d);
    dual_band=false;
}

static void verify_ht_association(u32 caps,unsigned streams,int wide,int shortGI,unsigned ampdu){
    struct wpa_supplicant ctx={&wpa_driver_ath9kmac_ops,WPA_DISCONNECTED};
    mockCaps=caps;
    struct ath9k_driver *d=init(&ctx,"en4");
    assert(d);
    d->prefer40=1;
    u16 count=0,flags=0;
    u8 dfs=0;
    struct hostapd_hw_modes *modes=hardware(d,&count,&flags,&dfs,NULL,0);
    assert(modes&&count==1);
    const u16 expected=streams?(0xc|(wide?2:0)|(shortGI?(wide?0x60:0x20):0)):0;
    assert(modes[0].ht_capab==expected&&modes[0].a_mpdu_params==ampdu);
    assert(modes[0].mcs_set[0]==(streams?255:0)&&modes[0].mcs_set[1]==(streams==2?255:0));
    assert(modes[0].mcs_set[12]==(streams?1:0));

    struct wpa_scan_res *b=calloc(1,sizeof(*b)+35);
    assert(b);
    const u8 ap[6]={2,3,4,5,6,7};
    memcpy(b->bssid,ap,6);b->caps=0x11;b->freq=2412;b->ie_len=35;
    u8 *ie=(u8 *)(b+1);
    ie[0]=1;ie[1]=1;ie[2]=0x84;ie[3]=45;ie[4]=26;ie[5]=0x6e;ie[8]=ie[9]=255;
    ie[31]=61;ie[32]=2;ie[33]=1;ie[34]=5;
    d->bss[0]=b;d->count=1;
    request(&ctx,d,1);
    assert(captured.secondary==wide&&!!(captured.flags&Ath9kAdvHT)==!!streams);
    mockCaps=0; // A later reply must not replace the authenticated board profile.
    request(&ctx,d,2);
    assert(captured.secondary==wide);
    struct wpa_driver_associate_params assoc={0};
    const u8 rrm[]={70,5,WLAN_RRM_CAPS_NEIGHBOR_REPORT|WLAN_RRM_CAPS_BEACON_REPORT_TABLE|
        WLAN_RRM_CAPS_BEACON_REPORT_ACTIVE|WLAN_RRM_CAPS_BEACON_REPORT_PASSIVE,0,0,0,0};
    assoc.wpa_ie=rrm;assoc.wpa_ie_len=sizeof(rrm);
    assoc.mgmt_frame_protection=MGMT_FRAME_PROTECTION_REQUIRED;
    assert(!associate(d,&assoc)&&captured.operation==Ath9kAdvAssociate);
    assert(!!(captured.flags&Ath9kAdvHT)==!!streams);
    unsigned found=0,table=0;
    assert(WPA_GET_LE16(captured.data+24)&IEEE80211_CAP_RRM);
    for(size_t at=28;at<captured.dataLength;){
        const u8 *data=captured.data+at;
        assert(at+2<=captured.dataLength&&at+2+data[1]<=captured.dataLength);
        if(data[0]==70){
            ++table;
            const unsigned mask=WLAN_RRM_CAPS_NEIGHBOR_REPORT|WLAN_RRM_CAPS_BEACON_REPORT_TABLE|
                ((caps&Ath9kCapBackgroundScan)?WLAN_RRM_CAPS_BEACON_REPORT_PASSIVE:0)|
                ((caps&Ath9kCapBackgroundScan)&&(caps&(Ath9kCapActiveVisits|Ath9kCapRRMActive))?WLAN_RRM_CAPS_BEACON_REPORT_ACTIVE:0);
            assert(data[1]==5&&data[2]==mask);
        }
        if(data[0]==45){
            ++found;
            assert(data[1]==26&&WPA_GET_LE16(data+2)==expected&&data[4]==ampdu);
            assert(!memcmp(data+5,modes[0].mcs_set,16));
        }
        at+=2+data[1];
    }
    assert(found==!!streams&&table==1);
    free(modes[0].channels);free(modes[0].rates);free(modes);
    deinit(d);
    auth_deadline=0;auth_context=NULL;
}

static void neighbor_test(void){
    struct ath9k_driver d={0};
    d.client.association=19;d.frequency=2412;d.mac[0]=2;d.bssid[0]=4;
    d.ssid_len=1;d.ssid[0]='X';
    struct wpa_scan_res *b=calloc(1,sizeof(*b)+7);
    assert(b);d.bss[0]=b;d.count=1;b->bssid[0]=4;b->freq=2412;b->ie_len=7;
    const u8 capabilities[]={70,5,2,0,0,0,0};memcpy(b+1,capabilities,7);
    request_neighbors(&d);assert(d.neighborToken);
    u8 frame[46]={0xd0};frame[4]=2;frame[10]=frame[16]=4;
    frame[24]=5;frame[25]=5;
    const u8 candidate[]={52,13,6,0,0,0,0,1,0,0,0,0,81,11,7};
    memcpy(frame+27,candidate,15);neighbor_action(&d,frame,42);assert(!d.neighborChannels);
    frame[26]=d.neighborToken;
    for(size_t n=0;n<42;++n){neighbor_action(&d,frame,n);assert(!d.neighborChannels);}
    neighbor_action(&d,frame,42);assert(d.neighborChannels==Ath9kChannelBit(11));
    link_up=1;struct wpa_driver_scan_params params={0};
    assert(!scan(&d,&params)&&captured.scanChannelMask==Ath9kChannelBit(11)&&d.scanFreshOnly);
    d.scanCookie=0;assert(!scan(&d,&params)&&!captured.scanChannelMask);
    frame[24]=10;frame[25]=7;frame[27]=1;frame[30]=20;memcpy(frame+31,candidate,15);
    frame[10]=8;neighbor_action(&d,frame,46);assert(!d.neighborChannels);
    frame[10]=4;neighbor_action(&d,frame,46);assert(d.neighborChannels==Ath9kChannelBit(11));
    ++d.client.association;assert(!neighbor_current(&d,5));
    --d.client.association;clock_ms+=6100;assert(!neighbor_current(&d,5));
    clock_ms-=6100;link_up=0;free(b);
}
int main(void){
    neighbor_test();
    hidden_ssid_cache();
    struct wpa_supplicant ctx={&wpa_driver_ath9kmac_ops,WPA_DISCONNECTED};
    live=init(&ctx,"en4");assert(live);request(&ctx,live,1);
    const u64 ready_at=95000; // 20 s channel bring-up plus the 75 s IQ budget.
    const u64 prepare_ms=1000ULL*ATH9K_ADV_AUTH_PREPARATION_SECONDS;
    advance(ready_at);
    if(ctx.wpa_state!=WPA_AUTHENTICATING){
        puts("Reproduced: previous SME deadline disconnected before RF/IQ Ready; no Authentication frame queued");
        deinit(live);return 1;
    }
    assert(auth_deadline==prepare_ms&&!timeouts&&!disconnects&&auth_calls==1&&!retry_deadline);
    ready_event(live,0);assert(auth_deadline==prepare_ms); // old association
    ready_event(live,1);assert(auth_deadline==ready_at+7000&&retry_deadline==ready_at+2000&&!timeouts);
    const u64 confirm_at=ready_at+1000;
    advance(confirm_at);ready_event(live,1);
    assert(auth_deadline==ready_at+7000&&retry_deadline==ready_at+2000); // duplicate cannot extend
    request(&ctx,live,2);assert(auth_deadline==confirm_at+prepare_ms);
    ready_event(live,1);assert(auth_deadline==confirm_at+7000&&retry_deadline==confirm_at+2000);
    Ath9kAdvancedRequest confirm=live->pendingAuth;
    advance(confirm_at+2000);
    assert(auth_calls==3&&live->authTries==2&&retry_deadline==confirm_at+4000&&auth_deadline==confirm_at+7000);
    assert(!memcmp(&confirm,&live->pendingAuth,sizeof(confirm))); // exact same SAE payload and session
    ready_event(live,1);assert(auth_deadline==confirm_at+7000); // retry Ready cannot extend budget
    advance(confirm_at+4000);assert(auth_calls==4&&live->authTries==3&&!retry_deadline);
    advance(confirm_at+6999);assert(!timeouts&&auth_calls==4);
    advance(confirm_at+7000);assert(timeouts==1&&disconnects==1&&!retry_deadline);
    const u64 no_ready_at=confirm_at+7000+prepare_ms;
    request(&ctx,live,1);assert(auth_deadline==no_ready_at);
    advance(no_ready_at-1);assert(timeouts==1);
    advance(no_ready_at);assert(timeouts==2&&disconnects==2);
    /* An actual reset fences the retry instead of opening a new session. */
    request(&ctx,live,1);ready_event(live,1);const unsigned calls=auth_calls;
    ++live->client.generation;advance(no_ready_at+2000);assert(auth_calls==calls&&!live->authTries&&!retry_deadline);
    request(&ctx,live,1);ready_event(live,1);
    struct wpa_driver_scan_params scan_params;memset(&scan_params,0,sizeof(scan_params));
    int channels[]={2412,2462,5180,0};scan_params.freqs=channels;scan_params.num_ssids=1;
    scan_result=-1;assert(scan(live,&scan_params)&&live->authTries&&retry_deadline);
    scan_result=0;link_up=1;assert(!scan(live,&scan_params));
    assert(captured.scanChannelMask==0x401&&!(captured.flags&Ath9kAdvActiveScan));
    queued.eventType=Ath9kEventScanDone;queued.cookie=captured.cookie+1;poll_events(live,NULL);
    assert(live->scanCookie==captured.cookie&&scan(live,&scan_params)==-1);
    queued.eventType=Ath9kEventScanDone;queued.cookie=captured.cookie;poll_events(live,NULL);
    const u8 directed[]={'A','P','1'};scan_params.ssids[0].ssid=directed;scan_params.ssids[0].ssid_len=sizeof(directed);
    assert(!scan(live,&scan_params)&&(captured.flags&Ath9kAdvActiveScan)&&captured.ssidLength==3);
    const unsigned scans=scan_events;
    queued.eventType=Ath9kEventScanDone;queued.cookie=captured.cookie;queued.eventFlags=Ath9kScanTimedOut;
    poll_events(live,NULL);
    assert(scan_events==scans+1&&scan_aborted&&!live->scanCookie);
    scan_params.freqs=channels+2;assert(scan(live,&scan_params)==-1);link_up=0;
    assert(!live->authTries&&!retry_deadline);advance(no_ready_at+4000);assert(auth_calls==calls+1);
    ctx.wpa_state=WPA_COMPLETED;const u64 deadline=auth_deadline;sme_ath9kmac_auth_ready(&ctx,1);assert(auth_deadline==deadline);
    static const struct wpa_driver_ops other={.name="none"};ctx.driver=&other;ctx.wpa_state=WPA_AUTHENTICATING;
    sme_ath9kmac_arm_auth_timer(&ctx);assert(auth_deadline==no_ready_at+9000);
    sme_ath9kmac_auth_ready(&ctx,1);assert(auth_deadline==no_ready_at+9000);
    assert(!set_param(live,"security=3,ht40=0,hwccmp=0,rxccmp=1,powersave=1,amsdu=1,power=40"));
    assert(live->powerLimitTwiceDb==40&&(live->flags&Ath9kAdvPowerSave)&&(live->flags&Ath9kAdvTXAMSDU)&&
           (live->flags&Ath9kAdvRXCCMP)&&!(live->flags&Ath9kAdvHWCCMP));
    assert(set_param(live,"power=64")==-1&&live->powerLimitTwiceDb==40);
    assert(!set_param(live,"power=63")&&live->powerLimitTwiceDb==63);
    assert(!set_param(live,"power=40")&&live->powerLimitTwiceDb==40);
    struct wpa_scan_res *b=calloc(1,sizeof(*b)+40);assert(b);const u8 ap[6]={2,3,4,5,6,7},name[3]={'A','P','1'};
    memcpy(b->bssid,ap,6);b->caps=0x11;b->ie_len=3;u8 *ies=(u8 *)(b+1);ies[0]=1;ies[1]=1;ies[2]=0x84;
    live->bss[0]=b;live->count=1;live->authInProgress=0;
    struct wpa_driver_auth_params p;memset(&p,0,sizeof(p));p.bssid=ap;p.ssid=name;p.ssid_len=3;p.freq=2412;p.auth_alg=WPA_AUTH_ALG_FT;
    const u8 ft[]={54,3,1,2,0};p.ie=ft;p.ie_len=sizeof(ft);assert(!authenticate(live,&p));
    assert(captured.security==Ath9kSecuritySAE&&(captured.flags&Ath9kAdvFT)&&captured.powerLimitTwiceDb==40&&
           captured.dataLength==35&&!memcmp(captured.data+30,ft,5)&&WPA_GET_LE16(captured.data+24)==2);
    live->authInProgress=0;p.auth_alg=WPA_AUTH_ALG_OPEN;p.ie=NULL;p.ie_len=0;assert(!authenticate(live,&p));
    assert(captured.security==Ath9kSecuritySAE&&(captured.flags&Ath9kAdvPMKSACached)&&(captured.flags&Ath9kAdvPMF));
    struct wpa_driver_associate_params assoc;memset(&assoc,0,sizeof(assoc));assoc.mgmt_frame_protection=MGMT_FRAME_PROTECTION_REQUIRED;
    assert(!associate(live,&assoc)&&live->assocTries==1&&(captured.flags&Ath9kAdvPMF));
    unsigned supported=0,ht=0;for(size_t at=28;at<captured.dataLength;){const unsigned id=captured.data[at++],n=captured.data[at++];
        assert(at+n<=captured.dataLength);if(id==1){assert(n==1&&captured.data[at]==0x84);++supported;}if(id==45)++ht;at+=n;}
    assert(supported==1&&!ht);assoc_retry(live,NULL);assert(live->assocTries==2&&(captured.flags&Ath9kAdvContinue));
    ++live->client.generation;const unsigned attempts=live->assocTries;assoc_retry(live,NULL);assert(attempts==2&&!live->assocTries);
    auth_cancel(live);
    memcpy(live->bssid,ap,6);live->frequency=2412;live->secondary=1;
    queued.eventType=Ath9kEventChannelChanged;queued.channel=6;queued.linkUp=1;queued.eventFlags=1;
    queued.association=live->client.association+1;memcpy(queued.bssid,ap,6);
    const Ath9kAdvancedReply switched=queued;
    poll_events(live,NULL);assert(!channel_events&&live->frequency==2412);
    queued=switched;queued.association=live->client.association;queued.bssid[5]^=1;
    poll_events(live,NULL);assert(!channel_events&&live->frequency==2412);
    queued=switched;queued.association=live->client.association;
    poll_events(live,NULL);assert(channel_events==1&&live->frequency==2437&&!live->secondary);
    assert(switched_frequency==2437&&switched_width==CHAN_WIDTH_20);
    // FT-over-DS does not send a new over-the-air authentication. The
    // driver remains on the source until the SME confirms the response.
    link_up=1;mockCaps=live->radioCaps=Ath9kCapFTOverDS|Ath9kCapActiveVisits|Ath9kCapBackgroundScan;
    live->authInProgress=0;live->ftSession=0;live->bssid[5]=9;
    u8 req[14]={WLAN_ACTION_FT,1};memcpy(req+2,live->mac,6);memcpy(req+8,ap,6);
    assert(!action(live,2437,0,live->bssid,live->mac,live->bssid,req,sizeof(req),0,-1));
    assert(live->ftRequested&&!memcmp(live->ftTarget,ap,6));
    assert(ath9k_ft_pending(live,ap));
    assert(ath9k_ft_ready(live,live->bssid)==2);
    ft_timeout(live,NULL);
    assert(fallback_count==1&&!live->ftRequested&&!ath9k_ft_ready(live,live->bssid));
    ft_timeout(live,NULL);assert(fallback_count==1);
    live->ftCooldown=(struct os_reltime){0};
    assert(ath9k_ft_ready(live,live->bssid)==1);
    assert(!action(live,2437,0,live->bssid,live->mac,live->bssid,req,sizeof(req),0,-1));
    assert(ath9k_ft_pending(live,ap));
    ++live->ftGeneration;ft_timeout(live,NULL);assert(fallback_count==1);
    assert(!action(live,2437,0,live->bssid,live->mac,live->bssid,req,sizeof(req),0,-1));
    assert(ath9k_ft_pending(live,ap));
    p.local_state_change=1;p.auth_alg=WPA_AUTH_ALG_FT;
    assert(authenticate(live,&p)<0);
    assoc.bssid=ap;assoc.prev_bssid=live->ftSource;
    ft_auth=&p;ft_assoc=&assoc;
    Ath9kAdvancedReply response={0};
    response.eventType=Ath9kEventManagement;response.linkUp=1;response.channel=6;
    response.association=live->client.association;response.generation=live->client.generation;
    response.dataLength=40;response.data[0]=0xd0;
    memcpy(response.data+4,live->mac,6);memcpy(response.data+10,live->ftSource,6);
    memcpy(response.data+16,live->ftSource,6);response.data[24]=WLAN_ACTION_FT;response.data[25]=2;
    memcpy(response.data+26,live->mac,6);memcpy(response.data+32,ap,6);
    queued=response;queued.data[32]^=2;poll_events(live,NULL);
    queued=response;queued.generation++;poll_events(live,NULL);
    queued=response;queued.channel=11;poll_events(live,NULL);
    assert(!ft_callbacks&&live->ftRequested);
    queued=response;poll_events(live,NULL);
    assert(ft_callbacks==1&&!live->ftResponse&&!live->ftRequested&&live->ftDeferred);
    assert(!live->ftAuto);ft_timeout(live,NULL);assert(fallback_count==1);
    queued=response;poll_events(live,NULL);assert(ft_callbacks==1);
    ft_auth=NULL;ft_assoc=NULL;
    ready_event(live,live->client.association+1);assert(live->ftDeferred);
    ++live->client.generation;
    ready_event(live,live->client.association);
    assert(!live->ftDeferred&&captured.operation==Ath9kAdvAssociate&&captured.data[0]==0x20);
    assoc_cancel(live);live->authInProgress=0;
    struct wpa_driver_scan_params rrm={0};rrm.only_new_results=1;rrm.freqs=channels;
    rrm.duration_mandatory=1;assert(scan(live,&rrm)<0);rrm.duration_mandatory=0;
    assert(!scan(live,&rrm)&&!(captured.flags&Ath9kAdvActiveScan));live->scanCookie=0;
    rrm.num_ssids=1;
    assert(!scan(live,&rrm)&&(captured.flags&Ath9kAdvActiveScan));live->scanCookie=0;
    mockCaps=0;link_up=0;live->measurement=false;live->frequency=2437; // restore CSA test channel
    reconnect_scan(live);
    assert(!deauth(live,ap,8)&&captured.dataLength==2&&WPA_GET_LE16(captured.data)==8&&!memcmp(captured.bssid,ap,6));
    deinit(live);
    scan5GHz();
    const u32 both=Ath9kCapHT20|Ath9kCapHT40;
    verify_ht_association(both|Ath9kHTProfileBits(Ath9kHTBoardProfile(1,1,1)),1,1,1,0x1b);
    verify_ht_association(Ath9kCapHT20|Ath9kHTProfileBits(Ath9kHTBoardProfile(3,0,0)),2,0,0,0x1d);
    verify_ht_association(both|Ath9kHTProfileBits(Ath9kHTBoardProfile(3,1,0)),2,1,1,0x1d);
    verify_ht_association(Ath9kCapHT20,1,0,0,0x1d);
    verify_ht_association(0,0,0,0,0);
    verify_ht_association(Ath9kCapBackgroundScan,0,0,0,0);
    verify_ht_association(Ath9kCapBackgroundScan|Ath9kCapActiveVisits,0,0,0,0);
    verify_ht_association(Ath9kCapBackgroundScan|Ath9kCapRRMActive,0,0,0,0);
    puts("SME/backend: board profiles, hardware modes and association HT elements agree");
    puts("SME/backend: preparation, CSA identity, reconnect channel and fallback, fresh scan results, cancellation and deauth passed");
    return 0;
}
