#import "Ath9kService.h"
#import "Ath9kModel.h"
#import "Ath9kScanResults.h"
#import <time.h>
#import <CoreWLAN/CoreWLAN.h>
#import <dispatch/dispatch.h>
#import <ifaddrs.h>
#import <arpa/inet.h>

// Read only numeric counters from the service opened by this client.
static NSDictionary *radioCounters(const Ath9kClient *client,uint32_t generation) {
    io_service_t provider=IO_OBJECT_NULL;
    if(!client->connection || IOConnectGetService(client->connection,&provider)!=KERN_SUCCESS || !provider)
        return nil;
    NSMutableDictionary *values=[NSMutableDictionary dictionary];
    for(NSString *key in @[@"DiagnosticResetGeneration",@"StationEthernetRXBytes",@"StationEthernetTXBytes",
                           @"FamilyTXRecoveries",@"FamilyDMARecoveries",@"FamilyTXTimeouts",
                           @"FamilyTXTransportErrors",@"FamilyAssociationSerial",@"FamilyDMAActive",
                           @"FamilyRequestedPowerTwiceDb",@"FamilyPowerCeilingTwiceDb",
                           @"FamilyDescriptorCeilingTwiceDb",@"FamilyTXConfiguredDepth",
                           @"FamilyTXAggregateDepth",@"FamilyTXAggregateDepthFallbacks"]){
        NSString *full=[@"Ath9k" stringByAppendingString:key];
        id value=CFBridgingRelease(IORegistryEntryCreateCFProperty(provider,(__bridge CFStringRef)full,kCFAllocatorDefault,0));
        if([value isKindOfClass:NSNumber.class])values[key]=value;
    }
    id endGeneration=CFBridgingRelease(IORegistryEntryCreateCFProperty(provider,
        CFSTR("Ath9kDiagnosticResetGeneration"),kCFAllocatorDefault,0));
    IOObjectRelease(provider);
    if(![endGeneration isKindOfClass:NSNumber.class]||[endGeneration unsignedIntValue]!=generation)return nil;
    if(!values[@"DiagnosticResetGeneration"]||[values[@"DiagnosticResetGeneration"] unsignedIntValue]!=generation)return nil;
    return values;
}
static NSString *systemRadioCountry(void) {
    NSString *manual=[NSUserDefaults.standardUserDefaults stringForKey:@"Ath9kRadioCountryOverride"].uppercaseString;
    if([manual lengthOfBytesUsingEncoding:NSASCIIStringEncoding]==2){
        const char *letters=manual.UTF8String;
        if(letters[0]>='A'&&letters[0]<='Z'&&letters[1]>='A'&&letters[1]<='Z')return manual;
    }
    NSString *selected=nil;
    for(CWInterface *interface in CWWiFiClient.sharedWiFiClient.interfaces){
        if(interface.interfaceMode!=kCWInterfaceModeStation)continue;
        NSString *code=interface.countryCode.uppercaseString;
        if([code lengthOfBytesUsingEncoding:NSASCIIStringEncoding]!=2)continue;
        const char *ascii=code.UTF8String;
        if(ascii[0]<'A'||ascii[0]>'Z'||ascii[1]<'A'||ascii[1]>'Z')continue;
        if(selected&&![selected isEqualToString:code])return @"00";
        selected=code;
    }
    return selected?:@"00";
}

@interface Ath9kService () {
    Ath9kClient _client;
    dispatch_queue_t _queue;
    Ath9kScanResults _scanResults;
    BOOL _scanSamplePending;
    unsigned _scanStartPolls;
    NSMutableData *_pendingPassword;
    NSData *_pendingSSID;
    BOOL _closed;
}
@end
@implementation Ath9kService
// The short-lived window is for radio decisions. Only the visible list
// retains recent observations from other channel visits.
- (NSArray *)readRemainingPages:(const Ath9kControlReply *)first makeWindow:(BOOL)makeWindow {
    if (!(first->capabilities & Ath9kCapMoreBSS)) return nil;
    Ath9kScanResults window = {0};
    for (unsigned i = 0; i < first->networkCount; ++i)
        Ath9kScanResultsAdd(&window, &first->networks[i]);
    for (unsigned i = 1; i < ATH9K_CONTROL_PAGES; ++i) {
        Ath9kControlRequest q;
        Ath9kControlReply page;
        Ath9kRequestInit(&q);
        Ath9kRequestScanPage(&q, first, i);
        if (Ath9kClientCall(&_client, Ath9kGetStatus, &q, &page) != KERN_SUCCESS ||
            !Ath9kScanPageMatches(first, &page)) return nil;
        for (unsigned j = 0; j < page.networkCount; ++j)
            Ath9kScanResultsAdd(&window, &page.networks[j]);
        if (!(page.capabilities & Ath9kCapMoreBSS)) {
            for (size_t j = 0; j < window.count; ++j)
                Ath9kScanResultsAdd(&_scanResults, &window.entries[j]);
            return makeWindow ? Ath9kNetworkDictionaries(window.entries, window.count) : nil;
        }
    }
    return nil;
}
- (instancetype)init {
    self=[super init];if(self)_queue=dispatch_queue_create("br.com.jonasw8.connectivity.radio",DISPATCH_QUEUE_SERIAL);
    return self;
}
- (void)clearPending {
    if(_pendingPassword.length)Ath9kWipe(_pendingPassword.mutableBytes,_pendingPassword.length);
    _pendingPassword=nil;_pendingSSID=nil;
}
// A channel visit can be shorter than the one-second UI refresh. Sample
// only the read-only status selector, on the same queue as all other I/O.
- (void)scheduleScanSample {
    if (_scanSamplePending || (!_scanResults.scanning && !_scanStartPolls)) return;
    _scanSamplePending = YES;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_MSEC), _queue, ^{
        self->_scanSamplePending = NO;
        if (self->_closed || !self->_client.connection) return;
        if (!self->_scanResults.scanning && !self->_scanStartPolls) return;
        Ath9kControlRequest q;
        Ath9kControlReply reply;
        Ath9kRequestInit(&q);
        kern_return_t kr = Ath9kClientCall(&self->_client, Ath9kGetStatus, &q, &reply);
        if (kr != KERN_SUCCESS) {
            self->_scanStartPolls = 0;
            if (!self->_client.connection) [self clearPending];
            return; // The ordinary status poll handles errors and retries.
        }
        if (reply.scanning) self->_scanStartPolls = 0;
        else if (self->_scanStartPolls) --self->_scanStartPolls;
        Ath9kScanResultsObserve(&self->_scanResults, &reply, Ath9kGetStatus, 0,
                                clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000000);
        [self readRemainingPages:&reply makeWindow:NO];
        [self scheduleScanSample];
    });
}
- (void)watchExternalScan {
    // The external process accepts the command asynchronously. Look for
    // its first channel for up to one second without starting another scan.
    dispatch_async(_queue, ^{
        if (self->_closed || !self->_client.connection) return;
        self->_scanStartPolls = 10;
        [self scheduleScanSample];
    });
}
- (NSDictionary *)call:(uint32_t)selector request:(Ath9kControlRequest *)request error:(NSError **)error {
    if(_closed){if(error)*error=Ath9kControlError(kIOReturnNotAttached);return nil;}
    if(!_client.connection){
        _scanStartPolls=0;
        memset(&_scanResults,0,sizeof(_scanResults));
        kern_return_t kr=Ath9kClientOpen(&_client);
        if(kr!=KERN_SUCCESS){if(error)*error=Ath9kControlError(kr);return nil;}}
    Ath9kControlReply *reply=calloc(1,sizeof(*reply));
    if(!reply){if(error)*error=Ath9kControlError(kIOReturnNoMemory);return nil;}
    kern_return_t kr=Ath9kClientCall(&_client,selector,request,reply);
    NSMutableDictionary *snapshot=nil;
    if(kr==KERN_SUCCESS){
        Ath9kScanResultsObserve(&_scanResults,reply,selector,request->flags,
                                clock_gettime_nsec_np(CLOCK_UPTIME_RAW)/1000000);
        NSArray *window=[self readRemainingPages:reply makeWindow:YES];
        if(reply->scanning||selector!=Ath9kGetStatus)_scanStartPolls=0;
        [self scheduleScanSample];
        snapshot=[Ath9kReplyDictionary(reply) mutableCopy];
        snapshot[@"requiresPowerCycle"]=@(Ath9kClientRequiresPowerCycle(&_client,reply));
        if(window)snapshot[@"networks"]=window;
        if(window||_scanResults.count!=reply->networkCount||
           memcmp(_scanResults.entries,reply->networks,reply->networkCount*sizeof(Ath9kControlBSS))!=0)
            snapshot[@"visibleNetworks"]=Ath9kNetworkDictionaries(_scanResults.entries,_scanResults.count);
    }
    Ath9kChannelPlan channelPlan;
    if(snapshot&&(reply->capabilities&Ath9kCap5GHz)&&Ath9kClientReadChannelPlan(&_client,&channelPlan)==KERN_SUCCESS){
        snapshot[@"txChannelMask64"]=@(channelPlan.txMask);
        snapshot[@"channelBandCapabilities"]=@(channelPlan.bandCapabilities);
    }
    if(snapshot&&selector==Ath9kGetStatus){
        NSDictionary *counters=radioCounters(&_client,reply->generation);
        snapshot[@"radioCounters"]=counters;
        if(reply->linkUp&&[counters[@"FamilyDMAActive"] boolValue]){
            snapshot[@"requestedPowerLimitTwiceDb"]=counters[@"FamilyRequestedPowerTwiceDb"];
            snapshot[@"effectivePowerLimitTwiceDb"]=counters[@"FamilyPowerCeilingTwiceDb"];
            snapshot[@"descriptorPowerLimitTwiceDb"]=counters[@"FamilyDescriptorCeilingTwiceDb"];
        }
    }
    Ath9kLinkInfo link;
    if(snapshot&&selector==Ath9kGetStatus&&reply->linkUp&&
       Ath9kClientReadLinkInfo(&_client,reply,&link)==KERN_SUCCESS){
        snapshot[@"linkWidthMHz"]=@(link.channelWidthMHz);
        snapshot[@"linkRXRateKbps"]=@(link.rxRateKbps);
        snapshot[@"linkTXRateKbps"]=@(link.txRateKbps);
    }
    free(reply);
    if(kr!=KERN_SUCCESS){if(error)*error=Ath9kControlError(kr);
        if(kr==kIOReturnNotAttached||kr==kIOReturnNoDevice){[self clearPending];Ath9kClientClose(&_client);}}
    return snapshot;
}
- (void)finish:(Ath9kReplyHandler)completion snapshot:(NSDictionary *)snapshot error:(NSError *)error {
    dispatch_async(dispatch_get_main_queue(),^{completion(snapshot,error);});
}
- (NSString *)ipv4 {
    struct ifaddrs *list=NULL;NSString *address=@"";
    if(!_client.interfaceName[0]||getifaddrs(&list))return address;
    for(struct ifaddrs *p=list;p;p=p->ifa_next){
        if(!p->ifa_addr||p->ifa_addr->sa_family!=AF_INET||strcmp(p->ifa_name,_client.interfaceName))continue;
        char value[INET_ADDRSTRLEN]={};struct sockaddr_in *v=(struct sockaddr_in *)p->ifa_addr;
        if(inet_ntop(AF_INET,&v->sin_addr,value,sizeof(value)))address=[NSString stringWithUTF8String:value];
    }
    freeifaddrs(list);return address;
}
- (void)fetchStatusWithCompletion:(Ath9kReplyHandler)completion {
    dispatch_async(_queue,^{@autoreleasepool{
        Ath9kControlRequest q;Ath9kRequestInit(&q);NSError *error=nil;
        NSMutableDictionary *snapshot=[[self call:Ath9kGetStatus request:&q error:&error] mutableCopy];
        if(snapshot){
            snapshot[@"interface"]=[NSString stringWithUTF8String:self->_client.interfaceName]?:@"";
            snapshot[@"ipv4"]=[self ipv4];
            if([snapshot[@"linkUp"] boolValue]&&self->_pendingPassword&&self->_pendingSSID&&
                [[self->_pendingSSID base64EncodedStringWithOptions:0] isEqual:snapshot[@"ssidData"]]){
                NSError *keyError=nil;Ath9kKeychainSave(self->_pendingSSID,self->_pendingPassword,&keyError);
                [self clearPending];if(keyError)error=keyError;
            }
            if([snapshot[@"phase"] unsignedIntValue]==Ath9kRadioError)[self clearPending];
        }
        [self finish:completion snapshot:snapshot error:error];
    }});
}
- (NSDictionary *)countrySnapshot:(NSError **)error {
    Ath9kControlRequest q;Ath9kRequestInit(&q);
    NSDictionary *state=[self call:Ath9kGetStatus request:&q error:error];
    if(!state||[state[@"requiresPowerCycle"] boolValue]||[state[@"linkUp"] boolValue]||[state[@"scanning"] boolValue])return state;
    const unsigned phase=[state[@"phase"] unsignedIntValue];
    if(phase!=Ath9kIdle&&phase!=Ath9kRadioError)return state;

    NSString *selected=systemRadioCountry();
    if([selected isEqualToString:state[@"country"]])return state;
    memcpy(q.country,selected.UTF8String,2);
    NSError *countryError=nil;
    NSDictionary *updated=[self call:Ath9kSetCountry request:&q error:&countryError];
    if(!updated&&countryError.code==kIOReturnBadArgument&&![selected isEqualToString:@"00"]){
        // Unrecognized CoreWLAN code. Fall back to the kext's world policy.
        if([state[@"country"] isEqual:@"00"])return state;
        memcpy(q.country,"00",2);
        countryError=nil;
        updated=[self call:Ath9kSetCountry request:&q error:&countryError];
    }
    // A temporarily owned radio keeps its current plan until it goes idle.
    if(!updated&&countryError.code==kIOReturnBusy)return state;
    if(!updated&&error)*error=countryError;
    return updated;
}
- (void)prepareCountryWithCompletion:(Ath9kReplyHandler)completion {
    dispatch_async(_queue,^{@autoreleasepool{
        NSError *error=nil;
        NSDictionary *snapshot=[self countrySnapshot:&error];
        [self finish:completion snapshot:snapshot error:error];
    }});
}
- (void)scanWithCompletion:(Ath9kReplyHandler)completion {
    dispatch_async(_queue,^{@autoreleasepool{
        NSError *error=nil;
        NSDictionary *snapshot=[self countrySnapshot:&error];
        // The state can change between the menu click and this queue turn.
        // Preserve a failed snapshot so the UI can explain a terminal stop.
        const unsigned phase=[snapshot[@"phase"] unsignedIntValue];
        const unsigned capabilities=[snapshot[@"capabilities"] unsignedIntValue];
        const BOOL background=[snapshot[@"linkUp"] boolValue];
        if(snapshot&&([snapshot[@"requiresPowerCycle"] boolValue]||phase==Ath9kSleeping||
           (background&&!(capabilities&Ath9kCapBackgroundScan)))){
            error=Ath9kControlError(kIOReturnNotReady);
        }else if(snapshot&&([snapshot[@"scanning"] boolValue]||phase==Ath9kPreparing||
                 phase==Ath9kScanning||phase==Ath9kConnecting)){
            error=Ath9kControlError(kIOReturnBusy);
        }else if(snapshot){
            Ath9kControlRequest q;Ath9kRequestInit(&q);
            q.expectedGeneration=[snapshot[@"generation"] unsignedIntValue];
            q.flags=background?Ath9kScanBackground:(capabilities&Ath9kCapActiveScan)?Ath9kScanActive:0;
            if(background&&(capabilities&Ath9kCapActiveVisits))q.flags|=Ath9kScanActive;
            if(capabilities&Ath9kCap5GHz)q.flags|=Ath9kScanInclude5GHz;
            snapshot=[self call:Ath9kScan request:&q error:&error];
        }
        [self finish:completion snapshot:snapshot error:error];
    }});
}
- (void)connectNetwork:(NSDictionary<NSString *,id> *)network
              password:(NSString *)password remember:(BOOL)remember completion:(Ath9kReplyHandler)completion {
    // Make a bounded profile copy before crossing queues. No password is
    // inserted into this dictionary or persisted in preferences.
    NSDictionary *profile=[network copy];
    NSMutableData *typed=[[password dataUsingEncoding:NSUTF8StringEncoding] mutableCopy];
    dispatch_async(_queue,^{@autoreleasepool{
        [self clearPending];NSError *error=nil;NSDictionary *snapshot=nil;
        NSData *ssid=[[NSData alloc] initWithBase64EncodedString:profile[@"ssidData"]?:@"" options:0];
        NSString *bssid=profile[@"bssid"];unsigned channel=[profile[@"channel"] unsignedIntValue];
        unsigned security=[profile[@"security"] unsignedIntValue];
        Ath9kControlRequest q;Ath9kRequestInit(&q);
        NSMutableData *credential=typed;
        if(!ssid.length||ssid.length>32||!Ath9kChannelBit(channel)||security>Ath9kWPA2PSK||
            !Ath9kParseBSSID(bssid.UTF8String,q.bssid))error=Ath9kControlError(kIOReturnBadArgument);
        else{
            const BOOL powerSave=[profile[@"powerSave"] boolValue];
            const BOOL amsdu=[profile[@"amsdu"] boolValue];
            NSDictionary *state=[self countrySnapshot:&error];
            NSString *selected=state[@"country"];
            if((!state||[state[@"requiresPowerCycle"] boolValue])&&!error)error=Ath9kControlError(kIOReturnNotReady);
            if(!error&&[selected lengthOfBytesUsingEncoding:NSASCIIStringEncoding]!=2)error=Ath9kControlError(kIOReturnBadArgument);
            // A saved profile can come from a different adapter in this Mac.
            const uint32_t capabilities=[state[@"capabilities"] unsignedIntValue];
            q.flags=Ath9kNativeConnectFlags(capabilities,powerSave,amsdu);q.channel=channel;q.security=security;
            NSNumber *bandCapabilities=state[@"channelBandCapabilities"];
            const unsigned bandHT=channel>Ath9kChannels2GHz?Ath9kBand5GHzHT20:Ath9kBand2GHzHT20;
            const unsigned bandHT40=channel>Ath9kChannels2GHz?Ath9kBand5GHzHT40:Ath9kBand2GHzHT40;
            if(bandCapabilities&&!(bandCapabilities.unsignedIntValue&bandHT))q.flags&=~(Ath9kHT20|Ath9kTXAMSDU);
            const BOOL canUseHT40=bandCapabilities?(bandCapabilities.unsignedIntValue&bandHT40)!=0:
                (capabilities&Ath9kCapHT40)!=0;
            uint32_t width=0;
            if([profile[@"ht40"] boolValue]&&(q.flags&Ath9kHT20)&&canUseHT40){
                for(NSDictionary *network in state[@"networks"]){
                    if([network[@"channel"] unsignedIntValue]!=channel||
                       [bssid caseInsensitiveCompare:network[@"bssid"]]!=NSOrderedSame)continue;
                    width=Ath9kNativeChannelWidth(channel,[network[@"flags"] unsignedIntValue]);
                    break;
                }
                q.flags|=width;
            }
            q.powerLimitTwiceDb=profile[@"powerLimitTwiceDb"]?[profile[@"powerLimitTwiceDb"] unsignedIntValue]:40;q.ssidLength=(uint32_t)ssid.length;
            memcpy(q.ssid,ssid.bytes,ssid.length);
            if(!error)memcpy(q.country,selected.UTF8String,2);
            if(!error&&security==Ath9kWPA2PSK&&!credential.length)credential=[Ath9kKeychainRead(ssid,&error) mutableCopy];
            if(!error&&security==Ath9kWPA2PSK&&!Ath9kDerivePMK(q.ssid,q.ssidLength,credential.bytes,credential.length,q.pmk))
                error=[NSError errorWithDomain:@"Ath9kConnectivity" code:1 userInfo:@{NSLocalizedDescriptionKey:NSLocalizedString(@"Enter a WPA2 password of 8–63 bytes or a 64-character hexadecimal PSK.",nil)}];
            if(!error){
                snapshot=[self call:Ath9kConnect request:&q error:&error];
                if(width&&[error.domain isEqualToString:@"Ath9kControl"]&&error.code==kIOReturnNotPermitted){
                    error=nil;
                    q.flags&=~width;
                    snapshot=[self call:Ath9kConnect request:&q error:&error];
                }
            }
            if(snapshot&&remember&&security==Ath9kWPA2PSK){self->_pendingPassword=[credential mutableCopy];self->_pendingSSID=ssid;}
        }
        Ath9kWipe(&q,sizeof(q));
        if(credential.length)Ath9kWipe(credential.mutableBytes,credential.length);
        if(typed.length&&typed!=credential)Ath9kWipe(typed.mutableBytes,typed.length);
        [self finish:completion snapshot:snapshot error:error];
    }});
}
- (void)simple:(uint32_t)selector forget:(NSData *)ssid completion:(Ath9kReplyHandler)completion {
    dispatch_async(_queue,^{@autoreleasepool{
        if(selector==Ath9kDisconnect||selector==Ath9kForget)[self clearPending];
        Ath9kControlRequest q;Ath9kRequestInit(&q);NSError *error=nil;
        NSDictionary *snapshot=[self call:selector request:&q error:&error];
        if(selector==Ath9kForget&&ssid.length){NSError *keyError=nil;
            Ath9kKeychainDelete(ssid,&keyError);if(!error)error=keyError;}
        [self finish:completion snapshot:snapshot error:error];
    }});
}
- (void)disconnectWithCompletion:(Ath9kReplyHandler)completion {[self simple:Ath9kDisconnect forget:nil completion:completion];}
- (void)cancelScanWithCompletion:(Ath9kReplyHandler)completion {[self simple:Ath9kCancelScan forget:nil completion:completion];}
- (void)forgetSSID:(NSData *)ssid completion:(Ath9kReplyHandler)completion {[self simple:Ath9kForget forget:ssid completion:completion];}
- (void)dealloc {
    if(_pendingPassword.length)Ath9kWipe(_pendingPassword.mutableBytes,_pendingPassword.length);
    Ath9kClientClose(&_client);
}
- (void)shutdown {
    dispatch_sync(_queue,^{self->_closed=YES;[self clearPending];Ath9kClientClose(&self->_client);});
}
@end
