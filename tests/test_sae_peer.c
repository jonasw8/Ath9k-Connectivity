/* Run the complete upstream SME + Ath9kMac backend against a software SAE peer. */
#include "utils/includes.h"
#include "utils/common.h"
#include "utils/eloop.h"
#include "utils/wpabuf.h"
#include "common/sae.h"
#include "crypto/aes_wrap.h"
#include "common/ieee802_11_defs.h"
#include "common/wpa_common.h"
#include "wpa_supplicant_i.h"
#include "Ath9kAdvancedClient.h"
#include "../Vendor/wpa_supplicant/wpa_supplicant/config.h"
#include "config_ssid.h"
#include "rsn_supp/wpa.h"
#include "rsn_supp/wpa_i.h"
#include "rsn_supp/pmksa_cache.h"
#include <assert.h>
static const u8 sta[6]={2,3,4,5,6,7},ap[6]={2,8,9,10,11,12};
static const u8 name[]="TESTSAE",password[]="Test-Only-Password";
static Ath9kAdvancedReply events[32];static unsigned head,count,auths,assocs,rejects,transactions[3];static int h2e,wrong_password;
static const char *fault="none";static unsigned cachedAuths;
static unsigned scans,accessPointChannel=1;
static int channel_hit(void){return !strcmp(fault,"initial-channel-hit");}
static int channel_miss(void){return !strcmp(fault,"initial-channel-miss");}
static int bgscan_pacing(void){return !strcmp(fault,"bgscan-pacing");}
static int complete_handshake(void){return !strcmp(fault,"four-way")||channel_hit()||channel_miss()||bgscan_pacing();}
static u8 last_request[1200],last_response[1200];static size_t request_length,response_length;
static struct wpa_supplicant *station;
static struct sae_data peer;static struct sae_pt *pt;static u32 association,generation=1,eventSerial;
static void add(unsigned type,const void *data,size_t n){
 assert(count<32&&n<=2304);Ath9kAdvancedReply *r=&events[(head+count++)%32];memset(r,0,sizeof(*r));
 r->version=ATH9K_ADVANCED_ABI;r->size=sizeof(*r);r->token=1;r->association=association;r->generation=generation;r->eventType=type;r->channel=accessPointChannel;r->rssi=-30;r->eventSerial=++eventSerial;
 r->dataLength=n;if(n)memcpy(r->data,data,n);
}
/* An in-process test AP completes the ordinary SAE four-way handshake.
   All inputs/outputs are test memory passed through the driver's mock IOKit
   transport. The peer derives its PTK independently from its own SAE PMK. */
static struct wpa_ptk ap_ptk;
static u8 ap_nonce[WPA_NONCE_LEN];
static unsigned m2_seen,m4_seen,installed_keys,port_requested,fourway_complete;
static const u8 ap_rsn[]={48,26,1,0,0,15,172,4,1,0,0,15,172,4,1,0,0,15,172,8,0xc0,0,0,0,0,15,172,6};
static size_t ap_rsn_elements(u8 *out){
 memcpy(out,ap_rsn,sizeof(ap_rsn));size_t n=sizeof(ap_rsn);
 if(h2e){out[n++]=244;out[n++]=1;out[n++]=0x20;}return n;
}
static void ap_eapol(int third){
 u8 wire[256]={2,3},plain[128]={0};
 struct wpa_eapol_key *key=(struct wpa_eapol_key *)(wire+4);
 u8 *mic=(u8 *)(key+1),*length=mic+16,*data=length+2;
 unsigned flags=WPA_KEY_INFO_KEY_TYPE|WPA_KEY_INFO_ACK;
 size_t wrapped=0;
 key->type=2;key->replay_counter[7]=third?2:1;WPA_PUT_BE16(key->key_length,16);
 memcpy(key->key_nonce,ap_nonce,sizeof(ap_nonce));
 if(third){
  flags|=WPA_KEY_INFO_INSTALL|WPA_KEY_INFO_MIC|WPA_KEY_INFO_SECURE|WPA_KEY_INFO_ENCR_KEY_DATA;
  size_t n=ap_rsn_elements(plain);
  plain[n++]=221;plain[n++]=22;WPA_PUT_BE32(plain+n,RSN_KEY_DATA_GROUPKEY);n+=4;
  plain[n++]=1;plain[n++]=0;memset(plain+n,0x23,16);n+=16;
  plain[n++]=221;plain[n++]=28;WPA_PUT_BE32(plain+n,RSN_KEY_DATA_IGTK);n+=4;
  WPA_PUT_LE16(plain+n,4);n+=8;memset(plain+n,0x57,16);n+=16;
  if(n%8){plain[n++]=221;while(n%8)plain[n++]=0;}
  assert(!aes_wrap(ap_ptk.kek,ap_ptk.kek_len,n/8,plain,data));wrapped=n+8;
 }
 WPA_PUT_BE16(key->key_info,flags);WPA_PUT_BE16(length,wrapped);
 const size_t total=(size_t)(data-wire)+wrapped;WPA_PUT_BE16(wire+2,total-4);
 if(third)assert(!wpa_eapol_key_mic(ap_ptk.kck,ap_ptk.kck_len,WPA_KEY_MGMT_SAE,
                        RSN_HASH_NOT_SPECIFIED,0,wire,total,mic));
 add(Ath9kEventEAPOL,wire,total);
}
static void ap_check_response(const Ath9kAdvancedRequest *q){
 u8 wire[512],received[16],expected[16];
 assert(q->dataLength>=99&&q->dataLength<=sizeof(wire));
 memcpy(wire,q->data,q->dataLength);
 struct wpa_eapol_key *key=(struct wpa_eapol_key *)(wire+4);
 u8 *mic=(u8 *)(key+1);memcpy(received,mic,16);memset(mic,0,16);
 const unsigned flags=WPA_GET_BE16(key->key_info);
 assert((flags&(WPA_KEY_INFO_KEY_TYPE|WPA_KEY_INFO_MIC))==(WPA_KEY_INFO_KEY_TYPE|WPA_KEY_INFO_MIC));
 const int fourth=(flags&WPA_KEY_INFO_SECURE)!=0;
 if(!fourth){
  assert(!m2_seen++&&key->replay_counter[7]==1);
  assert(!wpa_pmk_to_ptk(peer.pmk,peer.pmk_len,"Pairwise key expansion",ap,sta,
                        ap_nonce,key->key_nonce,&ap_ptk,WPA_KEY_MGMT_SAE,WPA_CIPHER_CCMP,NULL,0,0));
 }else{assert(!m4_seen++&&key->replay_counter[7]==2);}
 assert(!wpa_eapol_key_mic(ap_ptk.kck,ap_ptk.kck_len,WPA_KEY_MGMT_SAE,
                          RSN_HASH_NOT_SPECIFIED,0,wire,q->dataLength,expected));
 assert(!memcmp(received,expected,16));
 if(!fourth)ap_eapol(1);
}
static void end_fourway(void *a,void *b){
 (void)a;(void)b;
 assert(station->wpa_state==WPA_COMPLETED&&m2_seen==1&&m4_seen==1&&installed_keys==7&&port_requested);
 fourway_complete=1;if(!bgscan_pacing())eloop_terminate();
}
static void beacon(void){
 u8 p[256]={0x80};memset(p+4,255,6);memcpy(p+10,ap,6);memcpy(p+16,ap,6);WPA_PUT_LE16(p+32,100);WPA_PUT_LE16(p+34,0x11);
 size_t n=36;p[n++]=0;p[n++]=sizeof(name)-1;memcpy(p+n,name,sizeof(name)-1);n+=sizeof(name)-1;
 const u8 ies[]={1,8,0x82,0x84,0x8b,0x96,0x8c,0x98,0xb0,0x6c,3,1,accessPointChannel};
 memcpy(p+n,ies,sizeof(ies));n+=sizeof(ies);n+=ap_rsn_elements(p+n);
 add(Ath9kEventBSS,p,n);add(Ath9kEventScanDone,NULL,0);
}
void Ath9kAdvancedInit(Ath9kAdvancedRequest *q,unsigned op){memset(q,0,sizeof(*q));q->version=ATH9K_ADVANCED_ABI;q->size=sizeof(*q);q->operation=op;}
int Ath9kAdvancedOpen(Ath9kAdvancedClient *c,Ath9kAdvancedReply *r){
 memset(c,0,sizeof(*c));c->connection=1;c->token=1;c->generation=generation;memset(r,0,sizeof(*r));memcpy(r->mac,sta,6);return 0;
}
void Ath9kAdvancedClose(Ath9kAdvancedClient *c){memset(c,0,sizeof(*c));}
int Ath9kAdvancedReadChannelPlan(Ath9kAdvancedClient *c,Ath9kChannelPlan *plan){
    (void)c;(void)plan;
    return -1;
}
static void auth(const Ath9kAdvancedRequest *q){
 ++auths;assert(q->dataLength>=30);assert(!memcmp(q->data+4,ap,6)&&!memcmp(q->data+10,sta,6)&&!memcmp(q->data+16,ap,6));
 if(WPA_GET_LE16(q->data+24)==WLAN_AUTH_OPEN){
  assert(!strcmp(fault,"pmksa-cache")||!strcmp(fault,"cache-reject"));
  assert(q->security==Ath9kSecuritySAE&&(q->flags&Ath9kAdvPMKSACached));++cachedAuths;
  add(Ath9kEventReady,NULL,0);events[(head+count-1)%32].cookie=q->cookie;
  u8 p[30]={0xb0};memcpy(p+4,sta,6);memcpy(p+10,ap,6);memcpy(p+16,ap,6);WPA_PUT_LE16(p+26,2);
  add(Ath9kEventManagement,p,sizeof(p));return;
 }
 assert(WPA_GET_LE16(q->data+24)==WLAN_AUTH_SAE);
 const unsigned transaction=WPA_GET_LE16(q->data+26),status=WPA_GET_LE16(q->data+28);int off=0,groups[]={19,0};unsigned response_status=0;
 assert(transaction==1||transaction==2);++transactions[transaction];
 /* Real kext readiness precedes completion. Completion carries the on-wire
    payload, with duration/sequence written by the MAC adapter. */
 if(strcmp(fault,"no-ready")){
  add(Ath9kEventReady,NULL,0);events[(head+count-1)%32].cookie=q->cookie;u8 wire[1200];assert(q->dataLength<=sizeof(wire));memcpy(wire,q->data,q->dataLength);
  WPA_PUT_LE16(wire+2,314);WPA_PUT_LE16(wire+22,auths<<4);
  add(Ath9kEventTXStatus,wire,q->dataLength);events[(head+count-1)%32].eventFlags=strcmp(fault,"no-ack-confirm")||transaction!=2||transactions[2]!=1;
 }
 if(!strcmp(fault,"no-ready"))return;
 if(request_length==q->dataLength-24&&!memcmp(last_request,q->data+24,request_length)){
  if(!strcmp(fault,"no-response")||!strcmp(fault,"stale-generation"))return;
  add(Ath9kEventManagement,last_response,response_length);return;
 }
 struct wpabuf *response=wpabuf_alloc(1024);assert(response);
 if(transaction==1){
  assert(status==(h2e?WLAN_STATUS_SAE_HASH_TO_ELEMENT:WLAN_STATUS_SUCCESS));
  groups[0]=WPA_GET_LE16(q->data+30);assert(groups[0]>=19&&groups[0]<=21);
  assert(!sae_set_group(&peer,groups[0]));peer.akmp=WPA_KEY_MGMT_SAE;
  const u8 *pw=wrong_password?(const u8 *)"Wrong-Peer-Password":password;const size_t pwlen=strlen((const char *)pw);
  if(h2e){pt=sae_derive_pt(groups,name,sizeof(name)-1,pw,pwlen,NULL,0);assert(pt);assert(!sae_prepare_commit_pt(&peer,pt,ap,sta,NULL,NULL));}
  else assert(!sae_prepare_commit(ap,sta,pw,pwlen,&peer));
  assert(sae_parse_commit(&peer,q->data+30,q->dataLength-30,NULL,NULL,groups,h2e,&off)==WLAN_STATUS_SUCCESS);
  assert(!sae_process_commit(&peer));assert(!sae_write_commit(&peer,response,NULL,NULL,0));
 }else{
  assert(transaction==2&&status==0);
  if(sae_check_confirm(&peer,q->data+30,q->dataLength-30,&off)<0){++rejects;response_status=1;eloop_terminate();}
  else assert(!sae_write_confirm(&peer,response));
 }
 u8 p[1200]={0xb0};memcpy(p+4,sta,6);memcpy(p+10,ap,6);memcpy(p+16,ap,6);
 WPA_PUT_LE16(p+24,3);WPA_PUT_LE16(p+26,transaction);WPA_PUT_LE16(p+28,response_status?response_status:transaction==1&&h2e?126:0);
 memcpy(p+30,wpabuf_head(response),wpabuf_len(response));
 request_length=q->dataLength-24;memcpy(last_request,q->data+24,request_length);
 response_length=30+wpabuf_len(response);memcpy(last_response,p,response_length);wpabuf_free(response);
 if(!strcmp(fault,"no-response")||!strcmp(fault,"stale-generation")||
    ((!strcmp(fault,"drop-commit")&&transaction==1)||
     ((!strcmp(fault,"drop-confirm")||!strcmp(fault,"no-ack-confirm"))&&transaction==2)))return;
 add(Ath9kEventManagement,p,response_length);
}
int Ath9kAdvancedCall(Ath9kAdvancedClient *c,Ath9kAdvancedRequest *q,Ath9kAdvancedReply *r){
 memset(r,0,sizeof(*r));r->version=ATH9K_ADVANCED_ABI;r->size=sizeof(*r);r->token=1;r->association=association;r->generation=generation;
 r->eventSerial=eventSerial;
 memcpy(r->mac,sta,6);memcpy(r->country,"BR",2);r->rxChannelMask=r->txChannelMask=8191;r->channel=accessPointChannel;
 r->phase=Ath9kConnecting;r->security=Ath9kSecuritySAE;memcpy(r->bssid,ap,6);
 if(bgscan_pacing()&&port_requested){r->linkUp=1;r->phase=Ath9kConnected;r->rssi=-75;}
 switch(q->operation){
 case Ath9kAdvScan:
  ++scans;
  if(bgscan_pacing()&&scans>1){
   assert(r->linkUp&&!(q->flags&Ath9kAdvActiveScan)&&!q->ssidLength);
   assert(scans<=3); // A third short scan would violate the backoff.
  }
  if(channel_hit()||channel_miss()){
   if(scans==1){
    assert(q->scanChannelMask==(1U<<10));
    if(channel_miss()){add(Ath9kEventScanDone,NULL,0);break;}
   }else assert(channel_miss()&&scans==2&&(!q->scanChannelMask||(q->scanChannelMask&1U)));
  }
  beacon();break;
 case Ath9kAdvEvent:if(count){*r=events[head];head=(head+1)%32;--count;}break;
 case Ath9kAdvAuthenticate:
  assert(q->channel==accessPointChannel);
  if(!association)++association;
  c->association=association;auth(q);r->association=association;break;
 case Ath9kAdvQuery:if(auths&&!strcmp(fault,"stale-generation")){generation=2;c->generation=r->generation=generation;}break;
 case Ath9kAdvAssociate:
  if(!cachedAuths||assocs){assert(station&&station->sme.sae.state==SAE_ACCEPTED);
   assert(station->sme.sae.pmk_len==peer.pmk_len&&!memcmp(station->sme.sae.pmk,peer.pmk,peer.pmk_len));}
  ++assocs;
  if(!strcmp(fault,"cache-reject")&&assocs==1){
   u8 p[30]={0x10};memcpy(p+4,sta,6);memcpy(p+10,ap,6);memcpy(p+16,ap,6);WPA_PUT_LE16(p+26,WLAN_STATUS_INVALID_PMKID);
   add(Ath9kEventManagement,p,sizeof(p));break;
  }
  if(!strcmp(fault,"drop-assoc")&&assocs<3)break;
  if(complete_handshake()){
   u8 response[96]={0x10};memcpy(response+4,sta,6);memcpy(response+10,ap,6);memcpy(response+16,ap,6);
   WPA_PUT_LE16(response+24,0x11);WPA_PUT_LE16(response+28,0xc001);
   add(Ath9kEventAssociated,response,30+ap_rsn_elements(response+30));
   memset(ap_nonce,0x71,sizeof(ap_nonce));ap_eapol(0);break;
  }
  eloop_terminate();break;
 case Ath9kAdvEAPOL:
  if(complete_handshake())ap_check_response(q);
  break;
 case Ath9kAdvKey:
  if(complete_handshake()&&q->algorithm){
   assert(q->dataLength==q->sequenceLength+16);const u8 *value=q->data+q->sequenceLength;
   if(q->flags&Ath9kAdvPairwise){assert(q->algorithm==Ath9kKeyCCMP&&!memcmp(value,ap_ptk.tk,16));installed_keys|=1;}
   else if(q->keyIndex==1){assert(q->algorithm==Ath9kKeyCCMP&&value[0]==0x23);installed_keys|=2;}
   else{assert(q->keyIndex==4&&q->algorithm==Ath9kKeyBIPCMAC128&&value[0]==0x57);installed_keys|=4;}
  }break;
 case Ath9kAdvPort:
  if(complete_handshake()&&(q->flags&1)){port_requested=1;eloop_register_timeout(0,50000,end_fourway,NULL,NULL);}
  break;
 default:break;
 }
 return 0;
}
static void timeout(void *a,void *b){(void)a;(void)b;eloop_terminate();}
int main(int argc,char **argv){
 assert(argc==3||argc==4);h2e=atoi(argv[2])!=0;if(argc==4){wrong_password=!strcmp(argv[3],"wrong-password");if(!wrong_password)fault=argv[3];}
 struct wpa_params params;memset(&params,0,sizeof(params));params.wpa_debug_level=MSG_INFO;
 struct wpa_global *global=wpa_supplicant_init(&params);assert(global);
 struct wpa_interface iface;memset(&iface,0,sizeof(iface));iface.ifname="ath9ktest";iface.driver="ath9kmac";iface.confname=argv[1];
 if(channel_hit()||channel_miss())iface.driver_param="initial_scan_channel=11";
 if(channel_hit())accessPointChannel=11;
 station=wpa_supplicant_add_iface(global,&iface,NULL);assert(station);
 if(!strcmp(fault,"pmksa-cache")||!strcmp(fault,"cache-reject")){
  u8 pmk[32],pmkid[16];memset(pmk,0x53,sizeof(pmk));memset(pmkid,0x27,sizeof(pmkid));
  assert(pmksa_cache_add(station->wpa->pmksa,pmk,sizeof(pmk),pmkid,NULL,0,ap,sta,station->conf->ssid,WPA_KEY_MGMT_SAE,NULL,WLAN_AUTH_SAE));
 }
 const int identity_valid=!memcmp(station->own_addr,sta,6);
#ifndef ATH9K_BASELINE_IDENTITY
 assert(identity_valid);
#else
 assert(!identity_valid);
#endif
 eloop_register_timeout(channel_miss()?9:bgscan_pacing()?4:strcmp(fault,"no-ready")?6:3,0,timeout,NULL,NULL);
 wpa_supplicant_run(global);eloop_cancel_timeout(timeout,NULL,NULL);wpa_supplicant_deinit(global);sae_clear_data(&peer);sae_deinit_pt(pt);
 printf("SOFTWARE SAE PEER: h2e=%d identity_valid=%d fault=%s auths=%u commit=%u confirm=%u assocs=%u rejects=%u\n",h2e,identity_valid,fault,auths,transactions[1],transactions[2],assocs,rejects);
 if(!strcmp(fault,"four-way"))return fourway_complete?0:1;
 if(channel_hit()||channel_miss())return fourway_complete&&scans==(channel_hit()?1U:2U)?0:1;
 if(bgscan_pacing())return fourway_complete&&scans==3&&assocs==1?0:1;
 if(!strcmp(fault,"drop-assoc"))return auths==2&&assocs==3&&!rejects?0:1;
 if(!strcmp(fault,"pmksa-cache"))return cachedAuths==1&&auths==1&&assocs==1?0:1;
 if(!strcmp(fault,"cache-reject"))return cachedAuths==1&&auths==3&&assocs==2&&!rejects?0:1;
 if(!strcmp(fault,"no-response"))return auths==3&&!assocs?0:1;
 if(!strcmp(fault,"stale-generation")||!strcmp(fault,"no-ready"))return auths==1&&!assocs?0:1;
 if(strcmp(fault,"none"))return assocs==1&&auths==3&&!rejects?0:1;
 return wrong_password?(rejects==1&&!assocs&&auths==2?0:1):(assocs==1&&auths==2&&!rejects?0:1);
}
