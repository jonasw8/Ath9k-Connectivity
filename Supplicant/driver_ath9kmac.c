/* Ath9kMac userspace SME backend. SPDX-License-Identifier: BSD-3-Clause */
#include "includes.h"
#include "common.h"
#include "eloop.h"
#include "driver.h"
#include "common/ieee802_11_defs.h"
#include "common/wpa_common.h"
#include "Ath9kAdvancedClient.h"
#include "../Shared/Ath9kHTCapabilities.h"
void sme_ath9kmac_auth_ready(void *ctx,int sae);
static void progress(unsigned state){fprintf(stderr,"ATH9K-AUTH-STATE %02u\n",state);}
struct ath9k_driver {
    void *ctx;Ath9kAdvancedClient client;Ath9kAdvancedReply reply;
    u8 mac[6],bssid[6],ssid[32],request_ies[1024];size_t ssid_len,request_ie_len;
    u32 security,flags,powerLimitTwiceDb;u64 nextCookie,m4Cookie;int ftSession,frequency,secondary,prefer40,authInProgress,authPreparing,reassoc,threshold,hysteresis,signalAbove,monitorTick;u16 sequence;
    Ath9kHTProfile htProfile;
    u32 associationFlags;
    struct wpa_scan_res *bss[128];struct os_reltime bssSeen[128];u32 bssSerial[128];size_t count;
    struct os_reltime bssNameSeen[128];
    Ath9kAdvancedRequest pendingAuth,pendingAssoc;
    u32 assocAssociation,assocGeneration,assocToken;unsigned assocTries;
    u32 authAssociation,authGeneration,authToken;unsigned authTries;
    unsigned initialScanChannel,lastConnectedChannel;
    u32 scanStartSerial,radioCaps,ftAssociation,ftGeneration;
    bool measurement,ftRequested,ftResponse,ftDeferred;
    u8 ftTarget[6],ftSource[6];
    struct os_reltime ftStarted,ftCooldown;
    bool ftAuto;
    u64 scanChannels;
    u64 scanCookie,neighborChannels;
    u32 neighborAssociation;
    u8 neighborToken,neighborSerial;
    struct os_reltime neighborStart;
    bool scanConnected,scanFreshOnly,scanAborted,reportFreshResults;
    struct os_reltime scanStarted, radioPreparationStarted, associationStarted;
};
void ath9k_ft_fallback(void *ctx);
int ath9k_ft_ready(void *priv,const u8 *source);
int ath9k_ft_pending(void *priv,const u8 *target);
static void ft_timeout(void *priv,void *arg){
    struct ath9k_driver *d=priv;
    (void)arg;
    if(!d->ftAuto)return;
    d->ftAuto=d->ftRequested=false;
    if(d->ftGeneration!=d->client.generation||d->ftAssociation!=d->client.association||
       d->authPreparing||d->authInProgress||os_memcmp(d->ftSource,d->bssid,6))return;
    ath9k_ft_fallback(d->ctx);
}
static void ft_cancel(struct ath9k_driver *d){
    eloop_cancel_timeout(ft_timeout,d,NULL);
    d->ftAuto=d->ftRequested=false;
}
int ath9k_ft_ready(void *priv,const u8 *source){
    struct ath9k_driver *d=priv;
    struct os_reltime t;
    if(!d||!(d->radioCaps&Ath9kCapFTOverDS)||os_memcmp(source,d->bssid,6))return 0;
    if(d->ftAuto)return 2;
    if(d->authPreparing||d->authInProgress||os_get_reltime(&t)||
       os_reltime_before(&t,&d->ftCooldown))return 0;
    d->ftRequested=false;
    return 1;
}
int ath9k_ft_pending(void *priv,const u8 *target){
    struct ath9k_driver *d=priv;
    if(!d->ftRequested||os_memcmp(target,d->ftTarget,6))return 0;
    d->ftCooldown=d->ftStarted;d->ftCooldown.sec+=30;
    if(eloop_register_timeout(1,0,ft_timeout,d,NULL)){
        d->ftRequested=false;return 0;
    }
    d->ftAuto=true;
    return 1;
}
static void start_timing(struct os_reltime *start){
    if(os_get_reltime(start))os_memset(start,0,sizeof(*start));
}
/* Only bounded elapsed times go to the app diagnostic. */
static void report_elapsed(struct os_reltime *start,char phase){
    struct os_reltime now,elapsed;
    if((start->sec||start->usec)&&!os_get_reltime(&now)&&!os_reltime_before(&now,start)){
        os_reltime_sub(&now,start,&elapsed);
        const u64 milliseconds=(u64)elapsed.sec*1000U+(u64)elapsed.usec/1000U;
        if(milliseconds<=UINT32_MAX)
            fprintf(stderr,"ATH9K-AUTH-ELAPSED %c %08x\n",phase,(unsigned)milliseconds);
    }
    os_memset(start,0,sizeof(*start));
}
static void auth_retry(void *eloop_ctx,void *timeout_ctx);
static void assoc_retry(void *eloop_ctx,void *timeout_ctx);
static void scan_watchdog(void *eloop_ctx,void *timeout_ctx);
static void assoc_cancel(struct ath9k_driver *d){
    eloop_cancel_timeout(assoc_retry,d,NULL);forced_memzero(&d->pendingAssoc,sizeof(d->pendingAssoc));
    d->ftDeferred=false;
    d->assocTries=d->assocAssociation=d->assocGeneration=d->assocToken=0;
}
/* Fixed metadata only. Never print SAE bodies, identities or keys. */
static void auth_metadata(char kind,const u8 *p,size_t n){
    if(n>=30&&p[0]==0xb0)
        fprintf(stderr,"ATH9K-AUTH-FRAME %c %04x %04x %04x\n",kind,
                WPA_GET_LE16(p+24),WPA_GET_LE16(p+26),WPA_GET_LE16(p+28));
}
static void auth_cancel(struct ath9k_driver *d){
    eloop_cancel_timeout(auth_retry,d,NULL);
    forced_memzero(&d->pendingAuth,sizeof(d->pendingAuth));
    d->authTries=d->authAssociation=d->authGeneration=d->authToken=0;
    d->authPreparing=0;
}
static int call(struct ath9k_driver *d,Ath9kAdvancedRequest *q){
    if(q->operation!=Ath9kAdvQuery&&q->operation!=Ath9kAdvEvent&&q->operation!=Ath9kAdvAcquire){
        Ath9kAdvancedRequest query;Ath9kAdvancedInit(&query,Ath9kAdvQuery);
        if(Ath9kAdvancedCall(&d->client,&query,&d->reply)){
            fprintf(stderr,"ATH9K-DRIVER-ERROR 00 %08x\n",d->client.lastIOError);return -1;
        }
    }
    const int status=Ath9kAdvancedCall(&d->client,q,&d->reply);
    if(status)fprintf(stderr,"ATH9K-DRIVER-ERROR %02u %08x\n",q->operation,d->client.lastIOError);
    return status;
}
/* mac80211 normally retries Authentication below the userspace SME. Ath9kMac
   owns that layer: at most three transmissions of this exact SAE body, on the
   same association/reset generation. No reset and no fresh SAE exchange. */
static void auth_retry(void *eloop_ctx,void *timeout_ctx){
    struct ath9k_driver *d=eloop_ctx;(void)timeout_ctx;
    if(!d->authTries||d->authTries>=3||d->authPreparing)return;
    Ath9kAdvancedRequest q;Ath9kAdvancedInit(&q,Ath9kAdvQuery);
    if(call(d,&q)||d->client.association!=d->authAssociation||
       d->client.generation!=d->authGeneration||d->client.token!=d->authToken||
       d->reply.phase!=Ath9kConnecting||
       d->reply.channel!=d->pendingAuth.channel||d->reply.secondary!=d->pendingAuth.secondary||
       d->reply.security!=d->pendingAuth.security||os_memcmp(d->reply.bssid,d->bssid,6)){
        auth_cancel(d);return;
    }
    q=d->pendingAuth;q.flags|=Ath9kAdvContinue;
    /* The transport stamps the fenced token/association/generation. The kext
       owns sequence assignment and verifies IQ before queueing a continuation. */
    if(Ath9kAdvancedCall(&d->client,&q,&d->reply)){
        fprintf(stderr,"ATH9K-DRIVER-ERROR 03 %08x\n",d->client.lastIOError);
        auth_cancel(d);return;
    }
    ++d->authTries;auth_metadata('T',q.data,q.dataLength);
    if(d->authTries<3)eloop_register_timeout(2,0,auth_retry,d,NULL);
}
static void assoc_retry(void *eloop_ctx,void *timeout_ctx){
    struct ath9k_driver *d=eloop_ctx;(void)timeout_ctx;
    if(!d->assocTries||d->assocTries>=3)return;
    Ath9kAdvancedRequest q;Ath9kAdvancedInit(&q,Ath9kAdvQuery);
    if(call(d,&q)||d->client.association!=d->assocAssociation||d->client.generation!=d->assocGeneration||
       d->client.token!=d->assocToken||d->reply.phase!=Ath9kConnecting||os_memcmp(d->reply.bssid,d->bssid,6)){
        assoc_cancel(d);return;}
    q=d->pendingAssoc;q.flags|=Ath9kAdvContinue;
    // The workloop rejects a retry after response, backoff, reset or teardown.
    if(Ath9kAdvancedCall(&d->client,&q,&d->reply)){assoc_cancel(d);return;}
    ++d->assocTries;
    if(d->assocTries<3)eloop_register_timeout(0,500000,assoc_retry,d,NULL);
}
static const u8 *bss_ssid(const u8 *ies,size_t length){
    while(length>=2&&ies[1]<=length-2){
        if(ies[0]==WLAN_EID_SSID)return ies[1]<=32?ies:NULL;
        const size_t next=2+ies[1];
        ies+=next;
        length-=next;
    }
    return NULL;
}
static bool named_ssid(const u8 *ssid){
    if(!ssid)return false;
    for(unsigned i=0;i<ssid[1];++i)if(ssid[2+i])return true;
    return false;
}
static void remember_bss(struct ath9k_driver *d,const Ath9kAdvancedReply *e){
    const int frequency=Ath9kChannelFrequency(e->channel);
    if(e->dataLength<36||e->dataLength>2304||!frequency)return;
    size_t i;for(i=0;i<d->count;++i)if(!os_memcmp(d->bss[i]->bssid,e->data+16,6))break;
    if(i==ARRAY_SIZE(d->bss)){i=0;for(size_t j=1;j<d->count;++j)
        if(os_reltime_before(&d->bssSeen[j],&d->bssSeen[i]))i=j;}
    const u8 *ies=e->data+36;
    const size_t length=e->dataLength-36;
    const u8 *ssid=bss_ssid(ies,length),*previousName=NULL;
    const bool named=named_ssid(ssid);
    const struct wpa_scan_res *previous=i<d->count?d->bss[i]:NULL;
    struct os_reltime now;
    if(ssid&&!named&&previous&&previous->freq==frequency&&!os_memcmp(previous->bssid,e->data+16,6)&&
       !os_get_reltime(&now)&&(d->bssNameSeen[i].sec||d->bssNameSeen[i].usec)&&
       !os_reltime_before(&now,&d->bssNameSeen[i])&&!os_reltime_expired(&now,&d->bssNameSeen[i],30)){
        const u8 *known=bss_ssid((const u8 *)(previous+1),previous->ie_len);
        if(named_ssid(known))previousName=known;
    }
    const size_t combined=previousName?length-ssid[1]+previousName[1]:length;
    struct wpa_scan_res *b=os_zalloc(sizeof(*b)+combined);if(!b)return;
    os_memcpy(b->bssid,e->data+16,6);b->freq=frequency;b->level=e->rssi;
    b->flags=WPA_SCAN_LEVEL_DBM;b->beacon_int=WPA_GET_LE16(e->data+32);b->caps=WPA_GET_LE16(e->data+34);
    b->tsf=WPA_GET_LE64(e->data+24);
    b->ie_len=combined;
    u8 *output=(u8 *)(b+1);
    if(previousName){
        const size_t prefix=ssid-ies,oldEnd=prefix+2+ssid[1],newEnd=prefix+2+previousName[1];
        os_memcpy(output,ies,prefix);
        os_memcpy(output+prefix,previousName,2+previousName[1]);
        os_memcpy(output+newEnd,ies+oldEnd,length-oldEnd);
    }else{
        os_memcpy(output,ies,length);
        if(named)start_timing(&d->bssNameSeen[i]);
        else os_memset(&d->bssNameSeen[i],0,sizeof(d->bssNameSeen[i]));
    }
    if(i<d->count)os_free(d->bss[i]);else ++d->count;
    d->bss[i]=b;d->bssSerial[i]=e->eventSerial;start_timing(&d->bssSeen[i]);
}
static void finish_scan(struct ath9k_driver *d,unsigned result){
    eloop_cancel_timeout(scan_watchdog,d,NULL);
    report_elapsed(&d->scanStarted,'S');
    union wpa_event_data event;
    os_memset(&event,0,sizeof(event));
    int frequencies[Ath9kChannels2GHz+Ath9kChannels5GHz];
    for(unsigned i=0;i<ARRAY_SIZE(frequencies);++i)
        if(d->scanChannels&(UINT64_C(1)<<i))frequencies[event.scan_info.num_freqs++]=Ath9kChannelFrequency(Ath9kChannelAt(i));
    if(event.scan_info.num_freqs)event.scan_info.freqs=frequencies;
    event.scan_info.aborted=d->scanAborted||
        (result!=Ath9kScanComplete&&result!=Ath9kScanPassiveFallback);
    d->reportFreshResults=d->scanFreshOnly||event.scan_info.aborted||result==Ath9kScanPassiveFallback;
    d->scanCookie=0;
    d->scanAborted=false;
    if(!event.scan_info.aborted)progress(2);
    wpa_supplicant_event(d->ctx,EVENT_SCAN_RESULTS,&event);
    d->reportFreshResults=false;
}
static void scan_watchdog(void *eloop_ctx,void *timeout_ctx){
    struct ath9k_driver *d=eloop_ctx;
    (void)timeout_ctx;
    if(!d->scanCookie)return;
    Ath9kAdvancedRequest request;
    Ath9kAdvancedInit(&request,Ath9kAdvCancelScan);
    request.cookie=d->scanCookie;
    (void)call(d,&request);
    finish_scan(d,Ath9kScanTimedOut);
}
static int action(void *,unsigned int,unsigned int,const u8 *,const u8 *,const u8 *,const u8 *,size_t,int,int);
static void clear_neighbors(struct ath9k_driver *d){
    d->neighborChannels=0;d->neighborToken=0;d->neighborAssociation=0;
}
static int neighbor_current(struct ath9k_driver *d,unsigned seconds){
    struct os_reltime now;
    return d->neighborAssociation&&d->neighborAssociation==d->client.association&&
        !os_get_reltime(&now)&&!os_reltime_before(&now,&d->neighborStart)&&
        !os_reltime_expired(&now,&d->neighborStart,seconds);
}
static void request_neighbors(struct ath9k_driver *d){
    if(!d->client.association||d->authInProgress||d->scanCookie||!d->ssid_len||d->ssid_len>32||
       ((d->neighborChannels||d->neighborToken)&&neighbor_current(d,5)))return;
    for(size_t i=0;i<d->count;++i){
        const struct wpa_scan_res *b=d->bss[i];
        if(b->freq!=d->frequency||os_memcmp(b->bssid,d->bssid,6))continue;
        const u8 *ie=(const u8 *)(b+1);
        for(size_t at=0;at+2<=b->ie_len;){
            const size_t len=ie[at+1];if(len>b->ie_len-at-2)return;
            if(ie[at]==WLAN_EID_RRM_ENABLED_CAPABILITIES&&len==5&&
               (ie[at+2]&WLAN_RRM_CAPS_NEIGHBOR_REPORT)){
                if(!++d->neighborSerial)++d->neighborSerial;
                u8 report[37]={WLAN_ACTION_RADIO_MEASUREMENT,WLAN_RRM_NEIGHBOR_REPORT_REQUEST,
                    d->neighborSerial,WLAN_EID_SSID,(u8)d->ssid_len};
                os_memcpy(report+5,d->ssid,d->ssid_len);
                clear_neighbors(d);
                if(!os_get_reltime(&d->neighborStart)&&
                   !action(d,d->frequency,0,d->bssid,d->mac,d->bssid,report,5+d->ssid_len,0,-1)){
                    d->neighborToken=report[2];d->neighborAssociation=d->client.association;
                }
                return;
            }
            at+=2+len;
        }
    }
}
/* The kernel has already applied the association and PMF checks. Hints can
 * shorten one unrestricted scan only. They never choose a BSSID or key. */
static void neighbor_action(struct ath9k_driver *d,const u8 *p,size_t n){
    if(n<27||p[0]!=0xd0||!d->client.association||os_memcmp(p+4,d->mac,6)||
       os_memcmp(p+10,d->bssid,6)||os_memcmp(p+16,d->bssid,6))return;
    size_t at=27;
    if(p[24]==WLAN_ACTION_RADIO_MEASUREMENT&&p[25]==WLAN_RRM_NEIGHBOR_REPORT_RESPONSE){
        if(!d->neighborToken||d->neighborToken!=p[26]||!neighbor_current(d,3))return;
    }else if(p[24]==WLAN_ACTION_WNM&&p[25]==WNM_BSS_TRANS_MGMT_REQ){
        if(n<31||!(p[27]&WNM_BSS_TM_REQ_PREF_CAND_LIST_INCLUDED)||!p[30])return;
        at=31;
        if(p[27]&WNM_BSS_TM_REQ_BSS_TERMINATION_INCLUDED)at+=12;
        if(p[27]&WNM_BSS_TM_REQ_ESS_DISASSOC_IMMINENT){
            if(at>=n)return;
            at+=1U+p[at];
        }
        if(at>n)return;
    }else return;
    u64 mask=0;
    while(at<n){
        if(n-at<2||p[at+1]>n-at-2)return;
        const size_t len=p[at+1];const u8 *v=p+at+2;
        if(p[at]==WLAN_EID_NEIGHBOR_REPORT){
            if(len<13)return;
            bool usable=!(v[0]&1U)&&os_memcmp(v,d->bssid,6)&&
                (v[0]|v[1]|v[2]|v[3]|v[4]|v[5]);
            for(size_t pos=13;pos<len;){
                if(len-pos<2||v[pos+1]>len-pos-2)return;
                if(v[pos]==3){
                    if(v[pos+1]!=1)return;
                    if(!v[pos+2])usable=false;
                }
                pos+=2U+v[pos+1];
            }
            /* Only global operating classes with a primary channel number. */
            if(usable&&((v[10]==81&&v[11]<=13)||
               (v[10]>=115&&v[10]<=127&&v[11]>=36)))mask|=Ath9kChannelBit(v[11]);
        }
        at+=2+len;
    }
    mask&=~Ath9kChannelBit(Ath9kChannelFromFrequency((unsigned)d->frequency));
    if(mask&&!os_get_reltime(&d->neighborStart)){
        d->neighborAssociation=d->client.association;d->neighborChannels=mask;d->neighborToken=0;
    }
}
static void poll_events(void *eloop_ctx,void *timeout_ctx){
    struct ath9k_driver *d=eloop_ctx;(void)timeout_ctx;
    for(unsigned i=0;i<64;++i){
        Ath9kAdvancedRequest q;Ath9kAdvancedInit(&q,Ath9kAdvEvent);if(call(d,&q))break;
        Ath9kAdvancedReply current=d->reply;Ath9kAdvancedReply *e=&current;
        if(e->linkUp&&e->phase==Ath9kConnected)
            d->lastConnectedChannel=Ath9kChannelFromFrequency((unsigned)d->frequency);
        if(!e->eventType)break;
        if(e->eventType==Ath9kEventBSS){remember_bss(d,e);continue;}
        if(e->eventType==Ath9kEventScanDone){
            if(!d->scanCookie||(e->cookie&&e->cookie!=d->scanCookie))continue;
            finish_scan(d,e->eventFlags);
            continue;
        }
        if(e->association!=d->client.association)continue;
        if(e->eventType==Ath9kEventReady){
            if(d->authPreparing&&e->cookie==d->pendingAuth.cookie){d->authPreparing=0;d->authGeneration=e->generation;
                const int sae=d->authTries&&WPA_GET_LE16(d->pendingAuth.data+24)==WLAN_AUTH_SAE;
                if(!(d->pendingAuth.flags&Ath9kAdvContinue)){
                    report_elapsed(&d->radioPreparationStarted,'R');
                    start_timing(&d->associationStarted);
                }
                if(d->pendingAuth.flags&Ath9kAdvFTOverDS){
                    // Event() deliberately cannot advance client generation.
                    // Refresh it after the target retune before releasing TX.
                    Ath9kAdvancedRequest now;Ath9kAdvancedInit(&now,Ath9kAdvQuery);
                    const bool valid=!call(d,&now)&&d->client.association==e->association&&d->ftDeferred&&d->assocAssociation==e->association&&
                        d->assocToken==d->client.token&&d->authToken==d->client.token&&
                        e->generation==d->client.generation;
                    auth_cancel(d);d->ftDeferred=false;
                    if(!valid||Ath9kAdvancedCall(&d->client,&d->pendingAssoc,&d->reply)){
                        assoc_cancel(d);d->authInProgress=0;
                        union wpa_event_data lost;os_memset(&lost,0,sizeof(lost));
                        lost.disassoc_info.locally_generated=1;
                        wpa_supplicant_event(d->ctx,EVENT_DISASSOC,&lost);
                    }else{
                        d->assocGeneration=d->client.generation;d->assocTries=1;
                        eloop_register_timeout(0,500000,assoc_retry,d,NULL);progress(6);
                    }
                    continue;
                }
                progress(4);sme_ath9kmac_auth_ready(d->ctx,sae);
                eloop_register_timeout(2,0,auth_retry,d,NULL);}
            continue;
        }
        if(d->authTries&&!d->authPreparing&&e->generation!=d->authGeneration&&
           e->eventType!=Ath9kEventDisconnected&&e->eventType!=Ath9kEventOverflow)continue;
        const u8 *p=e->data;size_t n=e->dataLength;union wpa_event_data event;os_memset(&event,0,sizeof(event));
        if(e->eventType==Ath9kEventEAPOL){drv_event_eapol_rx(d->ctx,d->bssid,p,n);continue;}
        if(e->eventType==Ath9kEventChannelChanged&&e->channel&&e->linkUp&&
           os_memcmp(e->bssid,d->bssid,6)==0){
            d->frequency=Ath9kChannelFrequency(e->channel);d->secondary=0;
            event.ch_switch.freq=d->frequency;event.ch_switch.ht_enabled=e->eventFlags&1U;
            event.ch_switch.ch_width=event.ch_switch.ht_enabled?CHAN_WIDTH_20:CHAN_WIDTH_20_NOHT;
            event.ch_switch.cf1=d->frequency;event.ch_switch.link_id=-1;
            wpa_supplicant_event(d->ctx,EVENT_CH_SWITCH,&event);continue;
        }
        if(e->eventType==Ath9kEventOverflow){clear_neighbors(d);auth_cancel(d);assoc_cancel(d);progress(11);wpa_supplicant_event(d->ctx,EVENT_DISASSOC,NULL);continue;}
        if(e->eventType==Ath9kEventAssociated&&n>=30){clear_neighbors(d);auth_cancel(d);assoc_cancel(d);d->authInProgress=0;
            report_elapsed(&d->associationStarted,'A');
            progress(7);
            os_memcpy(d->bssid,p+16,6);event.assoc_info.addr=d->bssid;event.assoc_info.reassoc=d->reassoc;
            event.assoc_info.req_ies=d->request_ies;event.assoc_info.req_ies_len=d->request_ie_len;
            event.assoc_info.resp_ies=p+30;event.assoc_info.resp_ies_len=n-30;
            event.assoc_info.freq=d->frequency;wpa_supplicant_event(d->ctx,EVENT_ASSOC,&event);continue;
        }
        if(e->eventType==Ath9kEventDisconnected){clear_neighbors(d);d->authInProgress=0;
            auth_cancel(d);assoc_cancel(d);progress(10);
            if(d->lastConnectedChannel){
                d->initialScanChannel=d->lastConnectedChannel;
                d->lastConnectedChannel=0;
            }
            event.disassoc_info.reason_code=e->eventFlags;
            if(n>=26){event.disassoc_info.addr=p+10;event.disassoc_info.reason_code=WPA_GET_LE16(p+24);}
            else event.disassoc_info.locally_generated=1;
            wpa_supplicant_event(d->ctx,EVENT_DISASSOC,&event);continue;
        }
        if(e->eventType==Ath9kEventTXStatus&&n>=24){
            /* Metadata follows actual completion, including late statuses for
               Commit after the SME has already submitted Confirm. */
            auth_metadata(e->eventFlags&1?'A':'N',p,n);
            event.tx_status.type=WLAN_FC_GET_TYPE(WPA_GET_LE16(p));event.tx_status.stype=WLAN_FC_GET_STYPE(WPA_GET_LE16(p));
            event.tx_status.dst=p+4;event.tx_status.data=p;event.tx_status.data_len=n;event.tx_status.ack=e->eventFlags&1;event.tx_status.link_id=-1;
            wpa_supplicant_event(d->ctx,EVENT_TX_STATUS,&event);continue;
        }
        if(e->eventType==Ath9kEventManagement&&n>=24){
            if(e->eventFlags&1){event.unprot_deauth.sa=p+10;event.unprot_deauth.da=p+4;
                event.unprot_deauth.reason_code=n>=26?WPA_GET_LE16(p+24):0;
                wpa_supplicant_event(d->ctx,p[0]==0xa0?EVENT_UNPROT_DISASSOC:EVENT_UNPROT_DEAUTH,&event);}
            else if(p[0]==0xb0&&n>=30){
                if(os_memcmp(p+4,d->mac,6)||os_memcmp(p+10,d->bssid,6)||os_memcmp(p+16,d->bssid,6))continue;
                auth_metadata('R',p,n);
                if(d->authTries&&WPA_GET_LE16(d->pendingAuth.data+24)==WLAN_AUTH_SAE&&
                   (WPA_GET_LE16(p+24)!=WLAN_AUTH_SAE||WPA_GET_LE16(p+26)!=WPA_GET_LE16(d->pendingAuth.data+26)))continue;
                if(d->authTries&&WPA_GET_LE16(p+24)==WPA_GET_LE16(d->pendingAuth.data+24)&&
                   WPA_GET_LE16(p+26)==(WPA_GET_LE16(p+24)==WLAN_AUTH_SAE?WPA_GET_LE16(d->pendingAuth.data+26):2))auth_cancel(d);
                progress(5);
                os_memcpy(event.auth.peer,p+10,6);os_memcpy(event.auth.bssid,p+16,6);
                event.auth.auth_type=WPA_GET_LE16(p+24);event.auth.auth_transaction=WPA_GET_LE16(p+26);event.auth.status_code=WPA_GET_LE16(p+28);
                event.auth.ies=p+30;event.auth.ies_len=n-30;event.auth.frame_body=p+24;event.auth.frame_body_len=n-24;
                wpa_supplicant_event(d->ctx,EVENT_AUTH,&event);
            }else if((p[0]==0x10||p[0]==0x30)&&n>=30){
                d->authInProgress=0;assoc_cancel(d);
                progress(7);
                event.assoc_reject.bssid=p+16;event.assoc_reject.status_code=WPA_GET_LE16(p+26);
                event.assoc_reject.resp_ies=p+30;event.assoc_reject.resp_ies_len=n-30;wpa_supplicant_event(d->ctx,EVENT_ASSOC_REJECT,&event);
            }else{if(e->linkUp&&e->channel==Ath9kChannelFromFrequency((unsigned)d->frequency))neighbor_action(d,p,n);
                event.rx_mgmt.frame=p;event.rx_mgmt.frame_len=n;event.rx_mgmt.freq=Ath9kChannelFrequency(e->channel);event.rx_mgmt.link_id=-1;
                if(n>=25&&p[0]==0xd0&&p[24]==WLAN_ACTION_FT){
                    struct os_reltime now;
                    if(n<40||p[25]!=2||!d->ftRequested||!e->linkUp||d->ftAssociation!=e->association||
                       d->ftGeneration!=e->generation||d->ftGeneration!=d->client.generation||
                       e->channel!=Ath9kChannelFromFrequency((unsigned)d->frequency)||
                       os_memcmp(d->bssid,d->ftSource,6)||
                       os_memcmp(p+4,d->mac,6)||os_memcmp(p+10,d->ftSource,6)||os_memcmp(p+16,d->ftSource,6)||
                       os_memcmp(p+26,d->mac,6)||os_memcmp(p+32,d->ftTarget,6)||os_get_reltime(&now)||
                       os_reltime_before(&now,&d->ftStarted)||os_reltime_expired(&now,&d->ftStarted,5))continue;
                    d->ftRequested=false;d->ftResponse=WPA_GET_LE16(p+38)==0;
                }
                // Only wpa_supplicant's validated FT response can call
                // mark_authenticated synchronously during this callback.
                wpa_supplicant_event(d->ctx,EVENT_RX_MGMT,&event);d->ftResponse=false;}
        }
    }
    if(d->threshold&&++d->monitorTick>=100){d->monitorTick=0;
        Ath9kAdvancedRequest q;Ath9kAdvancedInit(&q,Ath9kAdvQuery);
        if(!call(d,&q)&&d->reply.linkUp){int above=d->signalAbove;
            if(d->reply.rssi>=d->threshold+d->hysteresis)above=1;
            if(d->reply.rssi<=d->threshold-d->hysteresis)above=0;
            if(above!=d->signalAbove){if(!above)request_neighbors(d);d->signalAbove=above;union wpa_event_data event;os_memset(&event,0,sizeof(event));
                event.signal_change.above_threshold=above;event.signal_change.data.signal=d->reply.rssi;
                wpa_supplicant_event(d->ctx,EVENT_SIGNAL_CHANGE,&event);}}}
    eloop_register_timeout(0,10000,poll_events,d,NULL);
}
static void *init(void *ctx,const char *ifname){
    (void)ifname;struct ath9k_driver *d=os_zalloc(sizeof(*d));if(!d)return NULL;d->ctx=ctx;d->powerLimitTwiceDb=40;d->flags=Ath9kAdvHT|Ath9kAdvHWCCMP;
    if(Ath9kAdvancedOpen(&d->client,&d->reply)){os_free(d);return NULL;}
    os_memcpy(d->mac,d->reply.mac,6);eloop_register_timeout(0,10000,poll_events,d,NULL);return d;
}
static void deinit(void *priv){struct ath9k_driver *d=priv;ft_cancel(d);eloop_cancel_timeout(poll_events,d,NULL);
    eloop_cancel_timeout(scan_watchdog,d,NULL);
    auth_cancel(d);assoc_cancel(d);
    Ath9kAdvancedClose(&d->client);for(size_t i=0;i<d->count;++i)os_free(d->bss[i]);os_free(d);}
static int set_param(void *priv,const char *param){struct ath9k_driver *d=priv;
    if(param){
        const char initialChannel[]="initial_scan_channel=";
        const char *channel=os_strstr(param,initialChannel);
        if(channel){
            if(channel!=param&&channel[-1]!=' '&&channel[-1]!=',')return -1;
            const char *value=channel+sizeof(initialChannel)-1;char *end;
            const long selected=strtol(value,&end,10);
            if(end==value||(*end&&*end!=' '&&*end!=',')||selected<1||selected>165||
               !Ath9kChannelBit((unsigned)selected))return -1;
            d->initialScanChannel=(unsigned)selected;
        }
        const char *power=os_strstr(param,"power=");if(power){char *end;const long v=strtol(power+6,&end,10);
            if(end==power+6||(*end&&*end!=' '&&*end!=',')||v<1||v>63)return -1;
            d->powerLimitTwiceDb=(u32)v;}
        if(os_strstr(param,"powersave=1"))d->flags|=Ath9kAdvPowerSave;
        if(os_strstr(param,"amsdu=1"))d->flags|=Ath9kAdvTXAMSDU;
        if(os_strstr(param,"rxccmp=1"))d->flags|=Ath9kAdvRXCCMP;
        if(os_strstr(param,"security=4"))d->security=4;else if(os_strstr(param,"security=3"))d->security=3;else if(os_strstr(param,"security=1"))d->security=1;
        d->prefer40=os_strstr(param,"ht40=1")!=NULL;if(os_strstr(param,"hwccmp=0"))d->flags&=~Ath9kAdvHWCCMP;}return 0;}
static int scan(void *priv,struct wpa_driver_scan_params *params){
    struct ath9k_driver *d=priv;
    if(!params||params->num_ssids>1||d->scanCookie)return -1;
    Ath9kAdvancedRequest q;Ath9kAdvancedInit(&q,Ath9kAdvQuery);
    if(call(d,&q))return -1;
    const bool connected=d->reply.linkUp!=0;
    const bool band5=(d->reply.capabilities&Ath9kCap5GHz)!=0;
    // The upstream RRM client clears non-mandatory duration when the
    // driver has no dwell-time control. Refuse mandatory durations.
    const bool measurement=connected&&params->only_new_results&&params->freqs;
    if(params->duration_mandatory||(measurement&&params->num_ssids&&
        !(d->reply.capabilities&(Ath9kCapActiveVisits|Ath9kCapRRMActive))))return -1;
    Ath9kChannelPlan plan={0};
    if(band5&&Ath9kAdvancedReadChannelPlan(&d->client,&plan))return -1;
    const u64 allowed=band5?plan.rxMask:d->reply.rxChannelMask;
    u64 requested=0;
    Ath9kAdvancedInit(&q,Ath9kAdvScan);
    q.flags=Ath9kAdvBackground|(band5?Ath9kAdvScanInclude5GHz:0);
    if(params->num_ssids){
        const size_t n=params->ssids[0].ssid_len;
        if(n>sizeof(q.ssid)||(n&&!params->ssids[0].ssid))return -1;
        if(n){q.ssidLength=n;os_memcpy(q.ssid,params->ssids[0].ssid,n);}
        if(n||!connected||measurement)q.flags|=Ath9kAdvActiveScan;
    }
    if(params->freqs){
        for(const int *freq=params->freqs;*freq;++freq)
            requested|=Ath9kChannelBit(Ath9kChannelFromFrequency((unsigned)*freq));
        requested&=allowed;
        if(!requested)return -1;
    }
    const u64 hinted=connected&&!params->freqs&&!q.ssidLength&&neighbor_current(d,5)?
        (d->neighborChannels&allowed):0;
    if(hinted)requested=hinted;
    if(!connected&&d->initialScanChannel){
        const u64 preferred=Ath9kChannelBit(d->initialScanChannel);
        if((allowed&preferred)&&(!requested||(requested&preferred)))requested=preferred;
    }
    q.scanChannelMask=(u32)requested;
    q.scanChannelMaskHigh=(u32)(requested>>32);
    q.cookie=++d->nextCookie;
    const int ret=Ath9kAdvancedCall(&d->client,&q,&d->reply);
    if(!ret){
        // The first accepted scan consumes the hint. If it misses, the SME
        // can scan again with its ordinary frequency list and select the AP.
        d->initialScanChannel=0;
        d->scanCookie=q.cookie;
        d->scanStartSerial=d->reply.eventSerial;
        d->scanChannels=requested?requested:allowed;
        d->scanConnected=connected;d->measurement=measurement;
        d->scanFreshOnly=!connected||params->only_new_results||hinted;
        if(hinted||!connected)clear_neighbors(d);
        d->scanAborted=false;
        start_timing(&d->scanStarted);
        /* Allow the driver's 90-second foreground deadline and event polling. */
        if(eloop_register_timeout(105,0,scan_watchdog,d,NULL)){
            Ath9kAdvancedInit(&q,Ath9kAdvCancelScan);
            q.cookie=d->scanCookie;
            (void)call(d,&q);
            d->scanCookie=0;
            return -1;
        }
        auth_cancel(d);assoc_cancel(d);d->authInProgress=0;
        progress(1);
    }
    return ret;
}
static struct wpa_scan_results *results(void *priv){struct ath9k_driver *d=priv;struct wpa_scan_results *r=os_zalloc(sizeof(*r));if(!r)return NULL;
    if(!d->count)return r;
    r->res=os_calloc(d->count,sizeof(*r->res));if(!r->res){os_free(r);return NULL;}
    struct os_reltime now;if(os_get_reltime(&now))return r;
    for(size_t i=0;i<d->count;++i){
        const struct wpa_scan_res *b=d->bss[i];
        if((!d->bssSeen[i].sec&&!d->bssSeen[i].usec)||os_reltime_before(&now,&d->bssSeen[i])||
           os_reltime_expired(&now,&d->bssSeen[i],30))continue;
        if(d->reportFreshResults){
            /* The current AP can be outside the off-channel scan mask. Keep
               a recently heard home AP in the comparison with new results. */
            const bool home=!d->measurement&&d->scanConnected&&b->freq==d->frequency&&!os_memcmp(b->bssid,d->bssid,6)&&
                !os_reltime_expired(&now,&d->bssSeen[i],10);
            const u32 distance=d->bssSerial[i]-d->scanStartSerial;
            const u64 channel=Ath9kChannelBit(Ath9kChannelFromFrequency((unsigned)b->freq));
            if(!home&&(!distance||distance>=0x80000000U||!(d->scanChannels&channel)))continue;
        }
        size_t n=sizeof(*b)+b->ie_len;r->res[r->num]=os_malloc(n);
        if(r->res[r->num]){os_memcpy(r->res[r->num],d->bss[i],n);struct os_reltime age;os_reltime_sub(&now,&d->bssSeen[i],&age);
            r->res[r->num]->age=(unsigned)(age.sec*1000+age.usec/1000);++r->num;}}return r;}
static const u8 *mac_addr(void *priv){return ((struct ath9k_driver *)priv)->mac;}
static int bssid(void *priv,u8 *out){os_memcpy(out,((struct ath9k_driver *)priv)->bssid,6);return 0;}
static int ssid(void *priv,u8 *out){struct ath9k_driver *d=priv;os_memcpy(out,d->ssid,d->ssid_len);return d->ssid_len;}
static void header(struct ath9k_driver *d,Ath9kAdvancedRequest *q,u8 subtype){
    q->data[0]=subtype;os_memcpy(q->data+4,d->bssid,6);os_memcpy(q->data+10,d->mac,6);os_memcpy(q->data+16,d->bssid,6);
    WPA_PUT_LE16(q->data+22,(d->sequence++&4095)<<4);
}
static unsigned discovered_security(const struct wpa_scan_res *b){
    if(!(b->caps&0x10))return Ath9kSecurityOpen;
    const u8 *ie=(const u8 *)(b+1);size_t left=b->ie_len;
    while(left>=2&&ie[1]<=left-2){
        if(ie[0]==48&&ie[1]>=18){const u8 *p=ie+2;size_t n=ie[1],at=6;
            const unsigned pairs=WPA_GET_LE16(p+at);at+=2;
            if(!pairs||pairs>(n-at)/4)return Ath9kSecurityPSK;
            at+=4*pairs;if(n-at<2)return Ath9kSecurityPSK;
            const unsigned count=WPA_GET_LE16(p+at);at+=2;if(!count||count>(n-at)/4)return Ath9kSecurityPSK;
            unsigned sae=0,eap=0,psk=0;
            for(unsigned i=0;i<count;++i,at+=4){if(p[at]||p[at+1]!=15||p[at+2]!=172)continue;
                sae|=p[at+3]==8||p[at+3]==9;eap|=p[at+3]==1||p[at+3]==3||p[at+3]==5;
                psk|=p[at+3]==2||p[at+3]==4||p[at+3]==6;}
            if(sae&&!psk&&!eap)return Ath9kSecuritySAE;
            if(eap&&!psk&&!sae)return Ath9kSecurityEAP;
        }
        left-=ie[1]+2;ie+=ie[1]+2;
    }
    return Ath9kSecurityPSK;
}
static int authenticate(void *priv,struct wpa_driver_auth_params *p){
    const unsigned channel=p?Ath9kChannelFromFrequency((unsigned)p->freq):0;
    struct ath9k_driver *d=priv;if(!p||!p->bssid||!p->ssid||!p->ssid_len||p->ssid_len>32||
        !channel||p->auth_data_len>950||p->ie_len>900||(p->ie_len&&!p->ie)||p->auth_data_len+p->ie_len>970||
        (p->auth_data_len&&!p->auth_data))return -1;
    const bool overDS=p->local_state_change&&p->auth_alg==WPA_AUTH_ALG_FT;
    if(p->local_state_change){
        if(!overDS)return -1;
        // For over-the-air FT the radio already sent Authentication.
        if(d->ftSession&&d->authInProgress&&!os_memcmp(d->bssid,p->bssid,6))return 0;
        if(!d->ftResponse||os_memcmp(d->ftTarget,p->bssid,6)||p->ie_len||p->auth_data_len||
            d->ssid_len!=p->ssid_len||os_memcmp(d->ssid,p->ssid,d->ssid_len))return -1;
    }
    const int continuation=d->authInProgress&&d->frequency==p->freq&&!os_memcmp(d->bssid,p->bssid,6);
    const int previousSecondary=d->secondary,previousFrequency=d->frequency;
    bool wideAllowed=false;
    if(!continuation){
        /* Pin a profile to this authentication, including SAE retransmits.
           Event delivery overwrites d->reply between auth and association. */
        Ath9kAdvancedRequest query;Ath9kAdvancedInit(&query,Ath9kAdvQuery);
        if(call(d,&query))return -1;
        const u32 caps=d->reply.capabilities;
        if(overDS&&(!(caps&Ath9kCapFTOverDS)||!d->reply.linkUp))return -1;
        d->radioCaps=caps;
        bool ht=(caps&Ath9kCapHT20)!=0;
        wideAllowed=(caps&Ath9kCapHT40)!=0;
        if(caps&Ath9kCap5GHz){
            Ath9kChannelPlan plan={0};
            if(Ath9kAdvancedReadChannelPlan(&d->client,&plan))return -1;
            const bool band5=channel>Ath9kChannels2GHz;
            ht=(plan.bandCapabilities&(band5?Ath9kBand5GHzHT20:Ath9kBand2GHzHT20))!=0;
            wideAllowed=(plan.bandCapabilities&(band5?Ath9kBand5GHzHT40:Ath9kBand2GHzHT40))!=0;
        }
        d->htProfile=Ath9kHTDecodeProfile(caps);
        d->associationFlags=d->flags;
        if(!(caps&Ath9kCapHardwareRXCCMP))d->associationFlags&=~Ath9kAdvRXCCMP;
        if(!(caps&Ath9kCapHardwareCCMP))d->associationFlags&=~Ath9kAdvHWCCMP;
        if(!ht)d->associationFlags&=~(Ath9kAdvHT|Ath9kAdvTXAMSDU);
        if(!(d->associationFlags&Ath9kAdvHT))wideAllowed=false;
    }
    os_memcpy(d->bssid,p->bssid,6);os_memcpy(d->ssid,p->ssid,p->ssid_len);d->ssid_len=p->ssid_len;d->frequency=p->freq;d->secondary=0;
    /* HT40 is opt-in and must match the AP's operation element. */
    if(continuation)d->secondary=previousSecondary;
    if(d->prefer40&&!continuation&&wideAllowed)for(size_t i=0;i<d->count;++i)if(!os_memcmp(d->bss[i]->bssid,p->bssid,6)){
        const u8 *ies=(const u8 *)(d->bss[i]+1);size_t left=d->bss[i]->ie_len;
        while(left>=2&&ies[1]<=left-2){if(ies[0]==61&&ies[1]>=2&&(ies[3]&4)){if((ies[3]&3)==1)d->secondary=1;else if((ies[3]&3)==3)d->secondary=-1;}left-=2+ies[1];ies+=2+ies[1];}
    }
    if(Ath9kChannelIsDFS(channel)){
        d->secondary=0;d->associationFlags&=~(Ath9kAdvPowerSave|Ath9kAdvRXCCMP);
    }
    if(!Ath9kChannelWidthValid(channel,d->secondary))d->secondary=0;
    Ath9kAdvancedRequest q;Ath9kAdvancedInit(&q,Ath9kAdvAuthenticate);q.flags=d->associationFlags|(continuation?Ath9kAdvContinue:0);q.cookie=++d->nextCookie;q.powerLimitTwiceDb=d->powerLimitTwiceDb;q.channel=channel;q.secondary=d->secondary;
    q.security=0;
    for(size_t i=0;i<d->count;++i)if(!os_memcmp(d->bss[i]->bssid,p->bssid,6)&&(d->bss[i]->caps&0x10))q.security=d->security?d->security:discovered_security(d->bss[i]);
    os_memcpy(q.bssid,p->bssid,6);os_memcpy(q.ssid,p->ssid,p->ssid_len);q.ssidLength=p->ssid_len;header(d,&q,0xb0);
    WPA_PUT_LE16(q.data+24,p->auth_alg&WPA_AUTH_ALG_SAE?3:p->auth_alg&WPA_AUTH_ALG_FT?2:0);
    if(p->auth_alg&WPA_AUTH_ALG_SAE)q.security=Ath9kSecuritySAE;
    if(q.security==Ath9kSecurityOpen){
        d->associationFlags&=~(Ath9kAdvRXCCMP|Ath9kAdvHWCCMP);
        q.flags&=~(Ath9kAdvRXCCMP|Ath9kAdvHWCCMP);
    }
    d->ftSession=(p->auth_alg&WPA_AUTH_ALG_FT)!=0;if(d->ftSession)q.flags|=Ath9kAdvFT;
    if(overDS)q.flags|=Ath9kAdvFTOverDS;
    if(q.security==Ath9kSecuritySAE&&(p->auth_alg&WPA_AUTH_ALG_OPEN))q.flags|=Ath9kAdvPMKSACached|Ath9kAdvPMF;
    if(p->auth_data_len){if(p->auth_data_len<4)return -1;os_memcpy(q.data+26,p->auth_data,p->auth_data_len);q.dataLength=26+p->auth_data_len;}
    else{WPA_PUT_LE16(q.data+26,1);q.dataLength=30;}
    if(p->ie_len){os_memcpy(q.data+q.dataLength,p->ie,p->ie_len);q.dataLength+=p->ie_len;}
    auth_cancel(d);assoc_cancel(d);d->security=q.security;int ret=call(d,&q);
    if(ret&&d->secondary&&!continuation){d->secondary=q.secondary=0;ret=call(d,&q);}
    if(ret&&overDS){
        os_memcpy(d->bssid,d->ftSource,6);d->frequency=previousFrequency;
        d->secondary=previousSecondary;d->ftSession=0;
    }
    if(!ret){d->m4Cookie=0;d->authInProgress=1;d->authPreparing=1;ft_cancel(d);
        if(!continuation){
            os_memset(&d->associationStarted,0,sizeof(d->associationStarted));
            start_timing(&d->radioPreparationStarted);
        }
        d->pendingAuth=q;d->authAssociation=d->client.association;d->authToken=d->client.token;d->authTries=1;
        auth_metadata('Q',q.data,q.dataLength);progress(3);}
    return ret;
}
static int associate(void *priv,struct wpa_driver_associate_params *p){
    struct ath9k_driver *d=priv;if(!p||p->wpa_ie_len>900||(p->wpa_ie_len&&!p->wpa_ie))return -1;
    const bool defer=d->authPreparing&&(d->pendingAuth.flags&Ath9kAdvFTOverDS);
    if(d->ftResponse&&(!defer||!p->prev_bssid||!p->bssid||os_memcmp(p->bssid,d->ftTarget,6)||
        os_memcmp(p->prev_bssid,d->ftSource,6)))return -1;
    if(defer&&!d->ftResponse)return -1;
    if(!defer)auth_cancel(d);
    Ath9kAdvancedRequest q;Ath9kAdvancedInit(&q,Ath9kAdvAssociate);q.flags=d->associationFlags;
    if(p->mgmt_frame_protection!=NO_MGMT_FRAME_PROTECTION)q.flags|=Ath9kAdvPMF;
    d->reassoc=p->prev_bssid!=NULL;header(d,&q,d->reassoc?0x20:0);WPA_PUT_LE16(q.data+24,0x421|(p->wpa_ie_len?0x10:0));WPA_PUT_LE16(q.data+26,10);
    size_t n=28;if(d->reassoc){os_memcpy(q.data+n,p->prev_bssid,6);n+=6;}const size_t iesStart=n;q.data[n++]=0;q.data[n++]=d->ssid_len;os_memcpy(q.data+n,d->ssid,d->ssid_len);n+=d->ssid_len;
    int learned=0,htLearned=0;
    for(size_t i=0;i<d->count;++i)if(!os_memcmp(d->bss[i]->bssid,d->bssid,6)){
        const u8 *ie=(const u8 *)(d->bss[i]+1);size_t left=d->bss[i]->ie_len;
        while(left>=2&&ie[1]<=left-2){if(ie[0]==45&&ie[1]==26)htLearned=1;
            if(ie[0]==1||ie[0]==50){if(!ie[1]||ie[1]>12||n+ie[1]+2>sizeof(q.data))return -1;
                os_memcpy(q.data+n,ie,ie[1]+2);n+=ie[1]+2;learned=1;}left-=ie[1]+2;ie+=ie[1]+2;}
    }
    if(!learned)return -1;
    const unsigned home=Ath9kChannelFromFrequency((unsigned)d->frequency);
    if(Ath9kChannelIsDFS(home)){
        if(n+8>sizeof(q.data))return -1;
        q.data[25]|=1; /* Spectrum management */
        q.data[n++]=33;q.data[n++]=2;q.data[n++]=0;
        q.data[n++]=(d->powerLimitTwiceDb<20?d->powerLimitTwiceDb:20)/2;
        q.data[n++]=36;q.data[n++]=2;q.data[n++]=(u8)home;q.data[n++]=1;
    }
    if((d->associationFlags&Ath9kAdvHT)&&htLearned){
        const size_t added=Ath9kHTElements(q.data+n,sizeof(q.data)-n,d->secondary!=0,d->htProfile);
        if(!added)return -1;
        n+=added;
    }
    if(n+ p->wpa_ie_len>1024||n+ p->wpa_ie_len-iesStart>sizeof(d->request_ies))return -1;
    if(p->wpa_ie_len)os_memcpy(q.data+n,p->wpa_ie,p->wpa_ie_len);
    n+=p->wpa_ie_len;
    int ext=0;
    for(size_t at=iesStart;at<n;){
        if(n-at<2||q.data[at+1]>n-at-2)return -1;
        const size_t len=q.data[at+1];
        if(q.data[at]==127&&len&&(d->associationFlags&Ath9kAdvHT)&&htLearned){q.data[at+2]|=1;ext=1;}
        if(q.data[at]==70&&len==5){
            // Let upstream RRM use its result-age path. No substitution
            // of wall time for the associated AP's TSF.
            if(!(d->radioCaps&Ath9kCapBackgroundScan))
                q.data[at+2]&=(u8)~WLAN_RRM_CAPS_BEACON_REPORT_PASSIVE;
            if(!(d->radioCaps&Ath9kCapBackgroundScan)||!(d->radioCaps&(Ath9kCapActiveVisits|Ath9kCapRRMActive)))
                q.data[at+2]&=(u8)~WLAN_RRM_CAPS_BEACON_REPORT_ACTIVE;
            WPA_PUT_LE16(q.data+24,WPA_GET_LE16(q.data+24)|IEEE80211_CAP_RRM);
        }
        at+=2+len;
    }
    if(!ext&&(d->associationFlags&Ath9kAdvHT)&&htLearned){
        if(n+3>1024)return -1;
        q.data[n++]=127;q.data[n++]=1;q.data[n++]=1;
    }
    q.dataLength=n;
    d->request_ie_len=n-iesStart;os_memcpy(d->request_ies,q.data+iesStart,d->request_ie_len);
    assoc_cancel(d);q.cookie=++d->nextCookie;
    if(defer){
        d->pendingAssoc=q;d->assocAssociation=d->client.association;
        d->assocToken=d->client.token;d->ftDeferred=true;
        return 0;
    }
    int ret=call(d,&q);if(!ret){d->pendingAssoc=q;d->assocAssociation=d->client.association;
        d->assocGeneration=d->client.generation;d->assocToken=d->client.token;d->assocTries=1;
        eloop_register_timeout(0,500000,assoc_retry,d,NULL);progress(6);}return ret;
}
static int set_key(void *priv,struct wpa_driver_set_key_params *p){
    struct ath9k_driver *d=priv;Ath9kAdvancedRequest q;Ath9kAdvancedInit(&q,Ath9kAdvKey);
    // A single PTK slot cannot install the next receive key while retaining
    // the old transmit key. The upstream SME retries with RX_TX after M4.
    if(p->key_flag&KEY_FLAG_NEXT)return -1;
    if(p->seq_len>6||(p->seq_len&&!p->seq)||p->key_idx<0||p->key_idx>5)return -1;
    if(p->alg==WPA_ALG_CCMP)q.algorithm=Ath9kKeyCCMP;else if(p->alg==WPA_ALG_BIP_CMAC_128)q.algorithm=Ath9kKeyBIPCMAC128;
    else if(p->alg!=WPA_ALG_NONE)return -1;
    if(q.algorithm&&(p->key_len!=16||!p->key))return -1;
    if(p->addr&&!(p->addr[0]&1)){q.flags|=Ath9kAdvPairwise;os_memcpy(q.bssid,p->addr,6);}
    q.keyIndex=p->key_idx;q.sequenceLength=p->seq_len;q.dataLength=p->seq_len+(q.algorithm?16:0);
    if(p->seq_len)os_memcpy(q.data,p->seq,p->seq_len);
    if(q.algorithm)os_memcpy(q.data+p->seq_len,p->key,16);
    if(q.algorithm==Ath9kKeyCCMP&&(q.flags&Ath9kAdvPairwise))q.cookie=d->m4Cookie;
    int ret=call(d,&q);if(!ret&&q.cookie)d->m4Cookie=0;
    forced_memzero(&q,sizeof(q));return ret;
}
static int port(void *priv,int authorized){struct ath9k_driver *d=priv;Ath9kAdvancedRequest q;Ath9kAdvancedInit(&q,Ath9kAdvPort);q.flags=(authorized!=0)|(authorized&&d->ftSession?Ath9kAdvFT:0);int ret=call(d,&q);if(!ret&&authorized){d->ftSession=0;progress(8);}return ret;}
static int eapol(void *priv,const u8 *dest,u16 proto,const u8 *p,size_t n,int no_encrypt,int link_id){
    struct ath9k_driver *d=priv;(void)link_id;if(proto!=ETH_P_EAPOL||n>1500||os_memcmp(dest,d->bssid,6))return -1;
    Ath9kAdvancedRequest q;Ath9kAdvancedInit(&q,Ath9kAdvEAPOL);q.flags=no_encrypt?0:Ath9kAdvEncrypted;q.dataLength=n;os_memcpy(q.data,p,n);
    const unsigned response=Ath9kPairwiseResponse(p,n);
    if(response==4)q.cookie=++d->nextCookie;
    const int result=call(d,&q);
    if(!result&&response)d->m4Cookie=response==4?q.cookie:0;
    return result;
}
static int management(void *priv,const u8 *p,size_t n,int noack,unsigned int freq,const u16 *csa,size_t csa_len,int no_encrypt,unsigned int wait,int link_id){
    struct ath9k_driver *d=priv;(void)noack;(void)csa;(void)csa_len;(void)no_encrypt;(void)wait;(void)link_id;
    if(n>2048||(freq&&freq!=(unsigned)d->frequency))return -1;
    Ath9kAdvancedRequest q;Ath9kAdvancedInit(&q,Ath9kAdvManagement);q.dataLength=n;os_memcpy(q.data,p,n);return call(d,&q);
}
static int action(void *priv,unsigned int freq,unsigned int wait,const u8 *dst,const u8 *src,const u8 *bss,const u8 *p,size_t n,int no_cck,int link_id){
    struct ath9k_driver *d=priv;(void)no_cck;if(n>2000||os_memcmp(dst,d->bssid,6)||os_memcmp(src,d->mac,6)||os_memcmp(bss,d->bssid,6))return -1;
    Ath9kAdvancedRequest q;Ath9kAdvancedInit(&q,Ath9kAdvManagement);header(d,&q,0xd0);os_memcpy(q.data+24,p,n);q.dataLength=n+24;
    const bool ft=n>=2&&p[0]==WLAN_ACTION_FT&&p[1]==1;
    if(ft&&(!(d->radioCaps&Ath9kCapFTOverDS)||n<14||os_memcmp(p+2,d->mac,6)||
       (p[8]&1)||!os_memcmp(p+8,d->bssid,6)||is_zero_ether_addr(p+8)||d->authPreparing))return -1;
    const int result=management(d,q.data,q.dataLength,0,freq,NULL,0,0,wait,link_id);
    if(ft&&!result){
        os_memcpy(d->ftSource,d->bssid,6);os_memcpy(d->ftTarget,p+8,6);
        d->ftRequested=true;d->ftAssociation=d->client.association;
        d->ftGeneration=d->client.generation;start_timing(&d->ftStarted);
    }
    return result;
}
static int deauth(void *priv,const u8 *addr,u16 reason){struct ath9k_driver *d=priv;ft_cancel(d);
    auth_cancel(d);assoc_cancel(d);d->authInProgress=0;
    Ath9kAdvancedRequest q;Ath9kAdvancedInit(&q,Ath9kAdvDisconnect);
    if(addr)os_memcpy(q.bssid,addr,6);
    q.dataLength=2;WPA_PUT_LE16(q.data,reason?reason:WLAN_REASON_DEAUTH_LEAVING);
    return call(d,&q);}
static int country(void *priv,const char *alpha2){struct ath9k_driver *d=priv;Ath9kAdvancedRequest q;Ath9kAdvancedInit(&q,Ath9kAdvAcquire);os_memcpy(q.country,alpha2,2);return call(d,&q);}
static int capa(void *priv,struct wpa_driver_capa *c){(void)priv;os_memset(c,0,sizeof(*c));
    c->key_mgmt=WPA_DRIVER_CAPA_KEY_MGMT_FT|WPA_DRIVER_CAPA_KEY_MGMT_FT_PSK|WPA_DRIVER_CAPA_KEY_MGMT_FT_SAE|WPA_DRIVER_CAPA_KEY_MGMT_WPA2|WPA_DRIVER_CAPA_KEY_MGMT_WPA2_PSK|WPA_DRIVER_CAPA_KEY_MGMT_SAE|WPA_DRIVER_CAPA_KEY_MGMT_PSK_SHA256|WPA_DRIVER_CAPA_KEY_MGMT_802_1X_SHA256;
    c->enc=WPA_DRIVER_CAPA_ENC_CCMP|WPA_DRIVER_CAPA_ENC_BIP;c->auth=WPA_DRIVER_AUTH_OPEN;
    c->flags=WPA_DRIVER_FLAGS_SME|WPA_DRIVER_FLAGS_SAE|WPA_DRIVER_FLAGS_CONTROL_PORT|WPA_DRIVER_FLAGS_MFP_OPTIONAL;
    c->rrm_flags=WPA_DRIVER_FLAGS_SUPPORT_RRM;
    c->flags2=WPA_DRIVER_FLAGS2_CONTROL_PORT_RX;c->max_scan_ssids=1;return 0;
}
static struct hostapd_hw_modes *hardware(void *priv,u16 *num,u16 *flags,u8 *dfs,char *alpha2,size_t alpha2_len){
    struct ath9k_driver *d=priv;Ath9kAdvancedRequest q;Ath9kAdvancedInit(&q,Ath9kAdvQuery);if(call(d,&q))return NULL;
    const bool band5=(d->reply.capabilities&Ath9kCap5GHz)!=0;
    Ath9kChannelPlan plan={0};
    if(band5){
        if(Ath9kAdvancedReadChannelPlan(&d->client,&plan))return NULL;
    }else{
        plan.rxMask=d->reply.rxChannelMask;plan.txMask=d->reply.txChannelMask;
        if(d->reply.capabilities&Ath9kCapHT20)plan.bandCapabilities|=Ath9kBand2GHzHT20;
        if(d->reply.capabilities&Ath9kCapHT40)plan.bandCapabilities|=Ath9kBand2GHzHT40;
    }
    const bool band2=!band5||(plan.rxMask&ATH9K_CHANNEL_MASK_2GHZ)!=0;
    const unsigned count=band2+band5;
    struct hostapd_hw_modes *modes=os_calloc(count,sizeof(*modes));
    if(!modes)return NULL;
    const int rates[]={10,20,55,110,60,90,120,180,240,360,480,540};
    for(unsigned band=0;band<count;++band){
        struct hostapd_hw_modes *mode=&modes[band];
        const bool is5GHz=!band2||band!=0;
        const unsigned first=is5GHz?Ath9kChannels2GHz:0;
        const unsigned channels=is5GHz?Ath9kChannels5GHz:Ath9kChannels2GHz;
        const unsigned firstRate=is5GHz?4:0;
        mode->mode=is5GHz?HOSTAPD_MODE_IEEE80211A:HOSTAPD_MODE_IEEE80211G;
        mode->num_channels=channels;mode->num_rates=ARRAY_SIZE(rates)-firstRate;
        mode->channels=os_calloc(channels,sizeof(*mode->channels));
        mode->rates=os_calloc(mode->num_rates,sizeof(*mode->rates));
        if(!mode->channels||!mode->rates){
            for(unsigned i=0;i<=band;++i){os_free(modes[i].channels);os_free(modes[i].rates);}
            os_free(modes);
            return NULL;
        }
        os_memcpy(mode->rates,rates+firstRate,mode->num_rates*sizeof(*mode->rates));
        for(unsigned i=0;i<channels;++i){
            struct hostapd_channel_data *channel=&mode->channels[i];
            channel->chan=Ath9kChannelAt(first+i);
            channel->freq=Ath9kChannelFrequency(channel->chan);
            channel->max_tx_power=d->powerLimitTwiceDb/2;
            const u64 bit=Ath9kChannelBit(channel->chan);
            if(!(plan.rxMask&bit))channel->flag|=HOSTAPD_CHAN_DISABLED;
            if(!(plan.txMask&bit))channel->flag|=HOSTAPD_CHAN_NO_IR;
            if(is5GHz&&Ath9kChannelIsDFS(channel->chan))channel->flag|=HOSTAPD_CHAN_RADAR;
        }
        const unsigned ht=is5GHz?Ath9kBand5GHzHT20:Ath9kBand2GHzHT20;
        const unsigned ht40=is5GHz?Ath9kBand5GHzHT40:Ath9kBand2GHzHT40;
        if(plan.bandCapabilities&ht){
            const Ath9kHTProfile profile=Ath9kHTDecodeProfile(d->reply.capabilities);
            mode->ht_capab=Ath9kHTCapability(profile,d->prefer40&&(plan.bandCapabilities&ht40));
            Ath9kHTMCS(mode->mcs_set,profile);
            mode->a_mpdu_params=profile.ampdu;
        }
    }
    if(alpha2&&alpha2_len>=3){os_memcpy(alpha2,d->reply.country,2);alpha2[2]=0;}
    *num=count;*flags=0;*dfs=0;return modes;
}
static int monitor(void *priv,int threshold,int hysteresis){struct ath9k_driver *d=priv;d->threshold=threshold;d->hysteresis=hysteresis;d->signalAbove=1;return 0;}
static int abort_scan(void *priv,u64 cookie){struct ath9k_driver *d=priv;(void)cookie;Ath9kAdvancedRequest q;Ath9kAdvancedInit(&q,Ath9kAdvCancelScan);
    if(!d->scanCookie)return -1;
    q.cookie=d->scanCookie;
    const int result=call(d,&q);if(!result)d->scanAborted=true;return result;}
static int signal_poll(void *priv,struct wpa_signal_info *info){struct ath9k_driver *d=priv;Ath9kAdvancedRequest q;Ath9kAdvancedInit(&q,Ath9kAdvQuery);
    if(call(d,&q))return -1;
    os_memset(info,0,sizeof(*info));info->frequency=d->frequency;info->data.signal=d->reply.rssi;info->current_noise=WPA_INVALID_NOISE;return 0;}
const struct wpa_driver_ops wpa_driver_ath9kmac_ops={
    .name="ath9kmac",.desc="Ath9kMac authenticated IOUserClient SME",
    .init=init,.deinit=deinit,.set_param=set_param,.get_mac_addr=mac_addr,.get_bssid=bssid,.get_ssid=ssid,
    .scan2=scan,.get_scan_results2=results,.authenticate=authenticate,.associate=associate,.set_key=set_key,
    .set_supp_port=port,.tx_control_port=eapol,.send_mlme=management,.send_action=action,.deauthenticate=deauth,.set_country=country,.get_capa=capa,.get_hw_feature_data=hardware,.signal_monitor=monitor,.signal_poll=signal_poll,.abort_scan=abort_scan
};
