#include "../Tools/Ath9kControlClient.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static unsigned closes=0,mode=0,pbkdf=0,calls=0;
CFMutableDictionaryRef IOServiceMatching(const char *name){assert(!strcmp(name,"Ath9kPCIDevice"));return (void *)1;}
io_service_t IOServiceGetMatchingService(mach_port_t port,CFMutableDictionaryRef dict){(void)port;assert(dict==(void *)1);return 11;}
kern_return_t IOServiceOpen(io_service_t service,mach_port_t task,uint32_t type,io_connect_t *out){assert(service==11&&task==55&&type==ATH9K_CONTROL_TYPE);*out=22;return 0;}
kern_return_t IOServiceClose(io_connect_t c){assert(c==22);++closes;return 0;}
kern_return_t IOObjectRelease(io_object_t o){assert(o==11);return 0;}
uint32_t mach_task_self(void){return 55;}
kern_return_t IORegistryEntryCreateIterator(io_registry_entry_t e,const char *plane,uint32_t options,io_iterator_t *out){(void)e;(void)plane;(void)options;(void)out;return -1;}
io_object_t IOIteratorNext(io_iterator_t i){(void)i;return 0;}
int IOObjectConformsTo(io_object_t o,const char *s){(void)o;(void)s;return 0;}
static unsigned lookups,releases;
static const char *recovery;
static int retained;
static bool failProvider;
kern_return_t IOConnectGetService(io_connect_t connection,io_service_t *provider){
 assert(connection==22);++lookups;
 if(failProvider)return kIOReturnNotAttached;
 *provider=11;return KERN_SUCCESS;
}
CFTypeRef IORegistryEntryCreateCFProperty(io_registry_entry_t e,CFStringRef s,CFAllocatorRef a,uint32_t o){
 assert(e==11&&!a&&!o);
 if(!strcmp(s,"Ath9kRecoveryState"))return recovery;
 assert(!strcmp(s,"Ath9kPassiveRXBuffersRetainedForSafety"));
 return &retained;
}
CFTypeID CFGetTypeID(CFTypeRef r){return r==&retained?2:1;}
CFTypeID CFStringGetTypeID(void){return 1;}
CFTypeID CFBooleanGetTypeID(void){return 2;}
int CFBooleanGetValue(CFBooleanRef value){assert(value==&retained);return retained;}
int CFStringHasSuffix(CFStringRef value,CFStringRef suffix){
 const size_t n=strlen(value),m=strlen(suffix);
 return n>=m&&!strcmp((const char *)value+n-m,suffix);
}
int CFStringGetCString(CFStringRef r,char *out,long n,uint32_t enc){(void)r;(void)out;(void)n;(void)enc;return 0;}
void CFRelease(CFTypeRef r){assert(r);++releases;}
static void testQuarantine(const Ath9kClient *c){
 Ath9kControlReply r={0};
 strcpy(r.lastError,"background-fast-away-failed");
 recovery="runtime-stopped-power-cycle-required";retained=1;
 r.phase=Ath9kSleeping;assert(!Ath9kClientRequiresPowerCycle(c,&r));
 r.phase=Ath9kConnected;assert(!Ath9kClientRequiresPowerCycle(c,&r)&&!lookups);
 r.phase=Ath9kRadioError;assert(Ath9kClientRequiresPowerCycle(c,&r));
 retained=0;assert(Ath9kClientRequiresPowerCycle(c,&r));
 recovery="runtime-stopped-verified-reset-required";assert(!Ath9kClientRequiresPowerCycle(c,&r));
 recovery=NULL;retained=1;assert(Ath9kClientRequiresPowerCycle(c,&r));
 retained=0;assert(!Ath9kClientRequiresPowerCycle(c,&r));
 failProvider=true;assert(!Ath9kClientRequiresPowerCycle(c,&r));
 strcpy(r.lastError,"radio-requires-power-cycle");assert(Ath9kClientRequiresPowerCycle(c,&r));
 assert(lookups==6&&releases==8);failProvider=false;
}
kern_return_t IOConnectCallStructMethod(io_connect_t c,uint32_t selector,const void *in,size_t inSize,void *out,size_t *outSize){
 ++calls;assert(c==22);
 if(selector==ATH9K_LINK_INFO_SELECTOR){
  assert(!in&&!inSize&&*outSize==32);
  if(mode==1)return kIOReturnBadArgument; // Driver without the optional selector.
  Ath9kLinkInfo *info=out;
  *info=(Ath9kLinkInfo){.version=ATH9K_LINK_INFO_ABI,.size=sizeof(*info),.generation=17,
      .channelWidthMHz=40,.rxRateKbps=300000,.txRateKbps=150000,.bssid={2,1,2,3,4,5},.channel=13};
  if(mode==2)--*outSize;
  if(mode==3)++info->generation;
  if(mode==4)++info->channel;
  if(mode==5)++info->bssid[5];
  if(mode==6)info->channelWidthMHz=80;
  if(mode==7)++info->version;
  return KERN_SUCCESS;
 }
 assert((selector==Ath9kGetStatus||selector==Ath9kDisconnect)&&inSize==136&&*outSize==2552&&*outSize<4096);
 const Ath9kControlRequest *q=in;assert(q->version==1&&q->size==136);
 Ath9kControlReply *reply=out;memset(reply,0,sizeof(*reply));reply->size=sizeof(*reply);reply->version=1;reply->generation=17;reply->channel=13;
 if(mode==1)--*outSize;
 if(mode==2)reply->networkCount=33;
 if(mode==3){reply->networkCount=1;reply->networks[0].channel=36;}
 if(mode==4){reply->networkCount=1;reply->networks[0].channel=13;reply->networks[0].ssidLength=33;}
 if(mode==5){reply->networkCount=1;reply->networks[0].channel=13;reply->networks[0].security=99;}
 if(mode==6)return -55;
 if(mode==7)reply->size=0;
 if(mode==8)return kIOReturnNotAttached;
 if(mode==9)return kIOReturnNoDevice;
 if(mode==10)return kIOReturnNotReady;
 return 0;
}
int CCKeyDerivationPBKDF(uint32_t alg,const char *p,size_t n,const uint8_t *ssid,size_t sn,uint32_t prf,unsigned rounds,uint8_t *out,size_t bytes){
 assert(alg==2&&prf==1&&rounds==4096&&bytes==32&&n==8&&!memcmp(p,"password",8)&&sn==4&&!memcmp(ssid,"IEEE",4));
 ++pbkdf;memset(out,0xa5,32);return 0;
}
static void testNativeConnectFlags(void){
    const uint32_t familyCaps=Ath9kCapScan|Ath9kCapConnect|Ath9kCapWPA2|Ath9kCapActiveScan|Ath9kCapHT20;
    const uint32_t ar9287Caps=familyCaps|Ath9kCapPowerSave|Ath9kCapTXAMSDU;
    const uint32_t baseline=Ath9kAutoReconnect|Ath9kHT20;
    assert(Ath9kNativeConnectFlags(familyCaps,true,true)==baseline);
    assert(Ath9kNativeConnectFlags(ar9287Caps,true,true)==(baseline|Ath9kPowerSave|Ath9kTXAMSDU));
    assert(Ath9kNativeConnectFlags(ar9287Caps,false,false)==baseline);
    assert(Ath9kNativeConnectFlags(familyCaps|Ath9kCapPowerSave,true,true)==(baseline|Ath9kPowerSave));
    assert(Ath9kNativeConnectFlags(familyCaps|Ath9kCapTXAMSDU,true,true)==(baseline|Ath9kTXAMSDU));
    assert(Ath9kNativeConnectFlags(familyCaps&~Ath9kCapHT20,true,true)==Ath9kAutoReconnect);
    assert(Ath9kNativeChannelWidth(149,Ath9kBSSHT40Plus)==Ath9kHT40Plus);
    assert(Ath9kNativeChannelWidth(153,Ath9kBSSHT40Minus)==Ath9kHT40Minus);
    assert(!Ath9kNativeChannelWidth(153,Ath9kBSSHT40Plus));
    assert(!Ath9kNativeChannelWidth(149,Ath9kBSSHT40Plus|Ath9kBSSHT40Minus));
    puts("Native connection: saved options are intersected with the current adapter capabilities");
}
int main(void){testNativeConnectFlags();Ath9kClient c;assert(Ath9kClientOpen(&c)==0&&c.connection==22);
 testQuarantine(&c);
 Ath9kControlRequest q;Ath9kRequestInit(&q);Ath9kControlReply *r=malloc(sizeof(*r));assert(r);
 assert(Ath9kClientCall(&c,Ath9kGetStatus,&q,r)==0&&c.generation==17);
 for(mode=1;mode<=7;++mode){memset(r,0xa5,sizeof(*r));assert(Ath9kClientCall(&c,Ath9kGetStatus,&q,r)!=0);
  const uint8_t *p=(const uint8_t *)r;for(size_t i=0;i<sizeof(*r);++i)assert(!p[i]);}
 Ath9kClientClose(&c);assert(!c.connection&&closes==1);Ath9kClientClose(&c);assert(closes==1);
 // Transient NotReady preserves the same port; terminal provider loss
 // closes it exactly once. A mutation is never automatically replayed.
 assert(Ath9kClientOpen(&c)==0);mode=10;
 assert(Ath9kClientCall(&c,Ath9kGetStatus,&q,r)==kIOReturnNotReady&&c.connection==22&&closes==1);
 for(mode=8;mode<=9;++mode){const unsigned before=calls,closed=closes;
  assert(Ath9kClientCall(&c,Ath9kDisconnect,&q,r)!=0);
  assert(calls==before+1&&closes==closed+1&&!c.connection&&!c.generation&&!c.interfaceName[0]);
  const uint8_t *bytes=(const uint8_t *)r;for(size_t i=0;i<sizeof(*r);++i)assert(!bytes[i]);
  assert(Ath9kClientOpen(&c)==0&&c.connection==22);
 }
 mode=0;assert(Ath9kClientCall(&c,Ath9kGetStatus,&q,r)==0&&c.generation==17);
 Ath9kLinkInfo info;
 const unsigned before=calls;
 assert(Ath9kClientReadLinkInfo(&c,r,&info)==kIOReturnNotReady&&calls==before);
 const uint8_t bssid[6]={2,1,2,3,4,5};
 r->linkUp=1;memcpy(r->bssid,bssid,sizeof(bssid));
 assert(Ath9kClientReadLinkInfo(&c,r,&info)==0&&info.channelWidthMHz==40&&info.rxRateKbps==300000&&info.txRateKbps==150000);
 for(mode=1;mode<=7;++mode){
  assert(Ath9kClientReadLinkInfo(&c,r,&info)!=KERN_SUCCESS&&c.connection==22);
  assert(!info.rxRateKbps&&!info.txRateKbps&&!info.channelWidthMHz);
 }
 Ath9kClientClose(&c);
 uint8_t b[32];assert(Ath9kParseBSSID("9c:63:5b:90:29:6e",b)&&b[0]==0x9c);
 assert(!Ath9kParseBSSID("ff:ff:ff:ff:ff:ff",b)&&!Ath9kParseBSSID("00:00:00:00:00:00",b)&&!Ath9kParseBSSID("9c:63:5b:90:29:6g",b));
 assert(!Ath9kDerivePMK((const uint8_t *)"IEEE",4,"x",SIZE_MAX,b)&&!pbkdf);
 assert(!Ath9kDerivePMK((const uint8_t *)"IEEE",4,"short",5,b)&&!pbkdf);
 assert(Ath9kDerivePMK((const uint8_t *)"IEEE",4,"password",8,b)&&pbkdf==1);
 const char *hex="000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
 assert(Ath9kDerivePMK((const uint8_t *)"IEEE",4,hex,64,b)&&b[0]==0&&b[31]==31&&pbkdf==1);
 assert(!Ath9kDerivePMK((const uint8_t *)"IEEE",4,"z00102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",64,b));
 for(unsigned i=0;i<32;++i)assert(!b[i]);
 free(r);puts("Userspace C transport: inband ABI, malformed/failed reply zeroing, BSSID validation, PBKDF2 parameters and raw PSK bounds passed");return 0;
}
