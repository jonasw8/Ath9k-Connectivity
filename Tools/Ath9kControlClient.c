#include "Ath9kControlClient.h"
#include <CommonCrypto/CommonCryptoError.h>
#include <CommonCrypto/CommonKeyDerivation.h>
#include <string.h>
#include <mach/mach.h>
void Ath9kWipe(void *p,size_t n){volatile uint8_t *v=p;while(n--)*v++=0;}
void Ath9kRequestInit(Ath9kControlRequest *q){memset(q,0,sizeof(*q));q->version=ATH9K_CONTROL_ABI;q->size=sizeof(*q);}
uint32_t Ath9kNativeConnectFlags(uint32_t capabilities,bool requestPowerSave,bool requestAMSDU){
    uint32_t flags=Ath9kAutoReconnect;
    if(capabilities&Ath9kCapHT20)flags|=Ath9kHT20;
    if(requestPowerSave&&(capabilities&Ath9kCapPowerSave))flags|=Ath9kPowerSave;
    if(requestAMSDU&&(capabilities&Ath9kCapTXAMSDU))flags|=Ath9kTXAMSDU;
    return flags;
}
uint32_t Ath9kNativeChannelWidth(unsigned channel,uint32_t advertised){
    const uint32_t width=advertised&(Ath9kBSSHT40Plus|Ath9kBSSHT40Minus);
    if(width==Ath9kBSSHT40Plus&&Ath9kChannelWidthValid(channel,1))return Ath9kHT40Plus;
    if(width==Ath9kBSSHT40Minus&&Ath9kChannelWidthValid(channel,-1))return Ath9kHT40Minus;
    return 0;
}
static void findInterface(io_service_t service,Ath9kClient *c){
        io_iterator_t children=IO_OBJECT_NULL;
        if(IORegistryEntryCreateIterator(service,kIOServicePlane,kIORegistryIterateRecursively,&children)==KERN_SUCCESS){
            io_registry_entry_t entry;
            while((entry=IOIteratorNext(children))){
                if(IOObjectConformsTo(entry,"IOEthernetInterface")){
                    CFTypeRef name=IORegistryEntryCreateCFProperty(entry,CFSTR("BSD Name"),kCFAllocatorDefault,0);
                    if(!name)name=IORegistryEntryCreateCFProperty(entry,CFSTR("IOBSDName"),kCFAllocatorDefault,0);
                    if(name&&CFGetTypeID(name)==CFStringGetTypeID()){
                        if(!CFStringGetCString(name,c->interfaceName,sizeof(c->interfaceName),kCFStringEncodingUTF8))c->interfaceName[0]=0;
                        c->interfaceName[sizeof(c->interfaceName)-1]=0;
                    }
                    if(name)CFRelease(name);
                }
                IOObjectRelease(entry);
            }
            IOObjectRelease(children);
        }
}
kern_return_t Ath9kClientOpen(Ath9kClient *c){
    if(!c)return kIOReturnBadArgument;
    memset(c,0,sizeof(*c));
    io_service_t service=IOServiceGetMatchingService(kIOMasterPortDefault,IOServiceMatching("Ath9kPCIDevice"));
    if(!service)return kIOReturnNotFound;
    kern_return_t kr=IOServiceOpen(service,mach_task_self(),ATH9K_CONTROL_TYPE,&c->connection);
    if(kr==KERN_SUCCESS)findInterface(service,c);else c->connection=IO_OBJECT_NULL;
    IOObjectRelease(service);return kr;
}
void Ath9kClientClose(Ath9kClient *c){if(c){if(c->connection)IOServiceClose(c->connection);memset(c,0,sizeof(*c));}}
kern_return_t Ath9kClientCall(Ath9kClient *c,uint32_t selector,Ath9kControlRequest *q,Ath9kControlReply *reply){
    if(!c||!c->connection||!q||!reply||selector>Ath9kCancelScan)return kIOReturnBadArgument;
    size_t size=sizeof(*reply);memset(reply,0,size);
    kern_return_t kr=IOConnectCallStructMethod(c->connection,selector,q,sizeof(*q),reply,&size);
    if(kr!=KERN_SUCCESS){memset(reply,0,sizeof(*reply));
        // Never replay a mutation after reconnect: only discard a terminal
        // provider handle. The next app poll may open the new service once.
        if(kr==kIOReturnNotAttached||kr==kIOReturnNoDevice)Ath9kClientClose(c);
        return kr;}
    if(size!=sizeof(*reply)||reply->version!=ATH9K_CONTROL_ABI||reply->size!=sizeof(*reply)||
       reply->networkCount>ATH9K_CONTROL_MAX_BSS||reply->ssidLength>32||
       reply->phase>Ath9kRadioError||(reply->channel&&!Ath9kChannelBit(reply->channel))||
       (reply->channel>Ath9kChannels2GHz&&!(reply->capabilities&Ath9kCap5GHz))||
       reply->rxChannelMask&~0x1fffU||reply->txChannelMask&~0x1fffU){
        memset(reply,0,sizeof(*reply));return kIOReturnBadMessageID;}
    for(unsigned i=0;i<reply->networkCount;++i)if(reply->networks[i].ssidLength>32||
       !Ath9kChannelBit(reply->networks[i].channel)||
       (reply->networks[i].channel>Ath9kChannels2GHz&&!(reply->capabilities&Ath9kCap5GHz))||
       reply->networks[i].security>Ath9kUnsupportedSecurity){
        memset(reply,0,sizeof(*reply));return kIOReturnBadMessageID;}
    reply->phaseName[sizeof(reply->phaseName)-1]=0;reply->lastError[sizeof(reply->lastError)-1]=0;
    c->generation=reply->generation;
    if(selector==Ath9kGetStatus&&!c->interfaceName[0]){
        io_service_t service=IOServiceGetMatchingService(kIOMasterPortDefault,IOServiceMatching("Ath9kPCIDevice"));
        if(service){findInterface(service,c);IOObjectRelease(service);}
    }
    return KERN_SUCCESS;
}
// Only inspect a failed session. Transient calibration flags, sleep and
// NotReady alone do not establish that the driver quarantined DMA.
bool Ath9kClientRequiresPowerCycle(const Ath9kClient *c,const Ath9kControlReply *status){
    if(!status||status->phase!=Ath9kRadioError)return false;
    if(!strncmp(status->lastError,"radio-requires-power-cycle",sizeof(status->lastError)))return true;
    io_service_t provider=IO_OBJECT_NULL;
    if(!c||!c->connection||IOConnectGetService(c->connection,&provider)!=KERN_SUCCESS||!provider)return false;
    CFTypeRef held=IORegistryEntryCreateCFProperty(provider,CFSTR("Ath9kPassiveRXBuffersRetainedForSafety"),kCFAllocatorDefault,0);
    CFTypeRef state=IORegistryEntryCreateCFProperty(provider,CFSTR("Ath9kRecoveryState"),kCFAllocatorDefault,0);
    IOObjectRelease(provider);
    const bool blocked=(held&&CFGetTypeID(held)==CFBooleanGetTypeID()&&CFBooleanGetValue((CFBooleanRef)held))||
        (state&&CFGetTypeID(state)==CFStringGetTypeID()&&CFStringHasSuffix((CFStringRef)state,CFSTR("-power-cycle-required")));
    if(held)CFRelease(held);
    if(state)CFRelease(state);
    return blocked;
}
kern_return_t Ath9kClientReadChannelPlan(Ath9kClient *c,Ath9kChannelPlan *out){
    if(!c||!c->connection||!out)return kIOReturnBadArgument;
    memset(out,0,sizeof(*out));
    Ath9kChannelPlan plan={0};size_t size=sizeof(plan);
    const kern_return_t kr=IOConnectCallStructMethod(c->connection,ATH9K_CHANNEL_PLAN_SELECTOR,NULL,0,&plan,&size);
    if(kr!=KERN_SUCCESS)return kr;
    if(!Ath9kChannelPlanValid(&plan,size,c->generation))return kIOReturnNotReady;
    *out=plan;
    return KERN_SUCCESS;
}
kern_return_t Ath9kClientReadLinkInfo(Ath9kClient *c,const Ath9kControlReply *status,Ath9kLinkInfo *out){
    if(!c||!c->connection||!status||!out)return kIOReturnBadArgument;
    memset(out,0,sizeof(*out));
    if(!status->linkUp)return kIOReturnNotReady;
    Ath9kLinkInfo info={0};size_t size=sizeof(info);
    const kern_return_t kr=IOConnectCallStructMethod(c->connection,ATH9K_LINK_INFO_SELECTOR,NULL,0,&info,&size);
    if(kr!=KERN_SUCCESS)return kr;
    if(size!=sizeof(info)||info.version!=ATH9K_LINK_INFO_ABI||info.size!=sizeof(info)||
       info.reserved||(info.channelWidthMHz!=20&&info.channelWidthMHz!=40))return kIOReturnBadMessageID;
    // A rebind, roam or retune between IOKit calls invalidates the pair.
    if(info.generation!=status->generation||info.channel!=status->channel||
       memcmp(info.bssid,status->bssid,sizeof(info.bssid)))return kIOReturnNotReady;
    *out=info;
    return KERN_SUCCESS;
}
static int hex(char c){if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;if(c>='A'&&c<='F')return c-'A'+10;return -1;}
int Ath9kParseBSSID(const char *s,uint8_t out[6]){
    if(!s||!out||strlen(s)!=17)return 0;
    uint8_t bytes[6],any=0;
    for(unsigned i=0;i<6;++i){int a=hex(s[3*i]),b=hex(s[3*i+1]);
        if(a<0||b<0||(i<5&&s[3*i+2]!=':'))return 0;
        bytes[i]=(uint8_t)(16*a+b);any|=bytes[i];}
    if(!any||(bytes[0]&1U))return 0;
    memcpy(out,bytes,6);return 1;
}
int Ath9kDerivePMK(const uint8_t *ssid,size_t n,const char *password,size_t length,uint8_t out[32]){
    if(!out)return 0;
    memset(out,0,32);
    if(!ssid||!n||n>32||length<8||length>64||!password||memchr(password,0,length))return 0;
    if(length==64){for(unsigned i=0;i<32;++i){int a=hex(password[2*i]),b=hex(password[2*i+1]);
        if(a<0||b<0){Ath9kWipe(out,32);return 0;}out[i]=(uint8_t)(16*a+b);}return 1;}
    if(length<8||length>63)return 0;
    if(CCKeyDerivationPBKDF(kCCPBKDF2,password,length,ssid,n,kCCPRFHmacAlgSHA1,4096,out,32)!=kCCSuccess){
        Ath9kWipe(out,32);return 0;}
    return 1;
}
