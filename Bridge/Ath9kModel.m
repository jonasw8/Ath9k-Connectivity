#import "Ath9kModel.h"
#import <Security/Security.h>
#import <mach/mach_error.h>
NSString *Ath9kSSIDString(const uint8_t *ssid,size_t n){
    NSData *data=[NSData dataWithBytes:ssid length:n];
    NSString *name=[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    return name.length?name:(n?[data description]:NSLocalizedString(@"(hidden network)",nil));
}
static NSString *advertisedProtection(uint32_t flags){
    if(flags&Ath9kBSSInvalidSecurityIE)
        return NSLocalizedString(@"Invalid security information",nil);
    if(flags&Ath9kBSSOWE)return NSLocalizedString(@"Enhanced Open (OWE)",nil);
    if(flags&Ath9kBSSSuiteB)return NSLocalizedString(@"Enterprise (Suite B)",nil);
    if(flags&Ath9kBSSRSN){
        if((flags&Ath9kBSSRSNGroupTKIP)&&(flags&Ath9kBSSRSNPairwiseCCMP))
            return NSLocalizedString(@"RSN (CCMP, TKIP group cipher)",nil);
        if(flags&Ath9kBSSRSNGroupTKIP)return NSLocalizedString(@"RSN (TKIP group cipher)",nil);
        if((flags&Ath9kBSSRSNGroupCCMP)&&(flags&Ath9kBSSRSNPairwiseTKIP)&&!(flags&Ath9kBSSRSNPairwiseCCMP))
            return NSLocalizedString(@"RSN (CCMP unavailable for unicast)",nil);
        NSMutableArray<NSString *> *ciphers=[NSMutableArray array];
        if(flags&Ath9kBSSCCMP)[ciphers addObject:@"CCMP"];
        if(flags&Ath9kBSSCCMP256)[ciphers addObject:@"CCMP-256"];
        if(flags&Ath9kBSSGCMP)[ciphers addObject:@"GCMP"];
        if(flags&Ath9kBSSTKIP)[ciphers addObject:@"TKIP"];
        if(!ciphers.count)return NSLocalizedString(@"Unrecognized RSN security",nil);
        return [NSString stringWithFormat:@"RSN (%@)",[ciphers componentsJoinedByString:@", "]];
    }
    if(flags&Ath9kBSSWPA1)return flags&Ath9kBSSTKIP?@"WPA / TKIP":@"WPA";
    if(flags&Ath9kBSSLegacyPrivacy)return NSLocalizedString(@"Legacy privacy (possible WEP)",nil);
    return @"";
}
NSString *Ath9kBSSIDString(const uint8_t *b){return [NSString stringWithFormat:@"%02x:%02x:%02x:%02x:%02x:%02x",b[0],b[1],b[2],b[3],b[4],b[5]];}
NSError *Ath9kControlError(kern_return_t kr){
    NSString *message;
    if(kr==kIOReturnNotFound)message=NSLocalizedString(@"Ath9kMac was not found. Load version 0.0.65 or later.",nil);
    else if(kr==kIOReturnUnsupported)message=NSLocalizedString(@"The loaded driver does not support this operation.",nil);
    else if(kr==kIOReturnBadMessageID)message=NSLocalizedString(@"Incompatible control response. Rebuild the app and driver from matching sources.",nil);
    else if(kr==kIOReturnNotPrivileged)message=NSLocalizedString(@"Open the app in the active local macOS session.",nil);
    else if(kr==kIOReturnBusy)message=NSLocalizedString(@"The radio is busy. Wait for the current operation to finish.",nil);
    else if(kr==kIOReturnNotPermitted)message=NSLocalizedString(@"The channel or power is outside the country or EEPROM limits.",nil);
    else if(kr==kIOReturnNotReady)message=NSLocalizedString(@"The radio is unavailable. Wait for it to resume or check the diagnostics.",nil);
    else {
        const char *raw=mach_error_string(kr);
        NSString *detail=raw?[NSString stringWithUTF8String:raw]:nil;
        NSString *code=[NSString stringWithFormat:@"0x%08x",(unsigned int)kr];
        message=[NSString stringWithFormat:NSLocalizedString(@"Ath9k control error %@ (%@).",nil),detail?:@(kr).stringValue,code];
    }
    return [NSError errorWithDomain:@"Ath9kControl" code:kr userInfo:@{NSLocalizedDescriptionKey:message}];
}
NSArray *Ath9kNetworkDictionaries(const Ath9kControlBSS *entries, size_t count){
    NSMutableArray *networks=[NSMutableArray arrayWithCapacity:count];
    for(size_t i=0;i<count;++i){const Ath9kControlBSS *b=&entries[i];
        [networks addObject:@{@"ssid":Ath9kSSIDString(b->ssid,b->ssidLength),@"ssidData":[[NSData dataWithBytes:b->ssid length:b->ssidLength] base64EncodedStringWithOptions:0],
            @"ssidLength":@(b->ssidLength),@"bssid":Ath9kBSSIDString(b->bssid),@"channel":@(b->channel),@"rssi":@(b->rssi),@"security":@(b->security),@"flags":@(b->flags),@"ht20":@((b->flags&1U)!=0),@"seenMs":@(b->seenMs),
            @"advertisedProtection":advertisedProtection(b->flags),@"rsnPSK":@((b->flags&Ath9kBSSRSNPSK)!=0),
            @"rsnGroupCCMP":@((b->flags&Ath9kBSSRSNGroupCCMP)!=0),@"rsnGroupTKIP":@((b->flags&Ath9kBSSRSNGroupTKIP)!=0),
            @"rsnPairwiseCCMP":@((b->flags&Ath9kBSSRSNPairwiseCCMP)!=0),@"rsnPairwiseTKIP":@((b->flags&Ath9kBSSRSNPairwiseTKIP)!=0)}];}
    return networks;
}
NSDictionary *Ath9kReplyDictionary(const Ath9kControlReply *s){
    NSArray *networks=Ath9kNetworkDictionaries(s->networks,s->networkCount);
    return @{@"version":@(s->version),@"generation":@(s->generation),@"phase":@(s->phase),
        @"state":([NSString stringWithUTF8String:s->phaseName]?:@""),@"error":([NSString stringWithUTF8String:s->lastError]?:@""),@"linkUp":@(s->linkUp),@"scanning":@(s->scanning),
        @"scanSerial":@(s->scanSerial),@"channel":@(s->channel),@"country":[[NSString alloc] initWithBytes:s->country length:2 encoding:NSASCIIStringEncoding]?:@"00",
        @"ssid":Ath9kSSIDString(s->ssid,s->ssidLength),@"ssidData":[[NSData dataWithBytes:s->ssid length:s->ssidLength] base64EncodedStringWithOptions:0],
        @"bssid":Ath9kBSSIDString(s->bssid),@"secure":@(s->secure),@"iqValid":@(s->iqValid),@"pmOn":@(s->pmOn),
        @"rxChannelMask":@(s->rxChannelMask),@"txChannelMask":@(s->txChannelMask),@"networks":networks,
        @"capabilities":@(s->capabilities),@"requestSerial":@(s->requestSerial),@"profilePowerLimitTwiceDb":@(s->powerLimitTwiceDb),@"csaCount":@(s->csaCount),@"roamCount":@(s->roamCount)};
}
static NSDictionary *query(NSData *ssid){
    return @{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService:@"br.com.jonasw8.Ath9kConnectivity.wpa2",
        (__bridge id)kSecAttrAccount:[ssid base64EncodedStringWithOptions:0],
        (__bridge id)kSecAttrSynchronizable:@NO};
}
static NSDictionary *legacyWPA2Query(NSData *ssid){
    NSMutableDictionary *q=[query(ssid) mutableCopy];
    q[(__bridge id)kSecAttrService]=@"br.com.jonasw8.Ath9kConnectivity.supplicant";
    q[(__bridge id)kSecAttrAccount]=[[ssid base64EncodedStringWithOptions:0] stringByAppendingString:@":1:"];
    return q;
}
static void keyError(OSStatus status,NSError **error){if(error)*error=[NSError errorWithDomain:NSOSStatusErrorDomain code:status
    userInfo:@{NSLocalizedDescriptionKey:CFBridgingRelease(SecCopyErrorMessageString(status,NULL))?:NSLocalizedString(@"Keychain operation failed.",nil)}];}
NSData *Ath9kKeychainRead(NSData *ssid,NSError **error){
    NSMutableDictionary *q=[query(ssid) mutableCopy];q[(__bridge id)kSecReturnData]=@YES;q[(__bridge id)kSecMatchLimit]=(__bridge id)kSecMatchLimitOne;
    CFTypeRef value=NULL;OSStatus status=SecItemCopyMatching((__bridge CFDictionaryRef)q,&value);
    if(status==errSecItemNotFound){
        [q addEntriesFromDictionary:legacyWPA2Query(ssid)];
        status=SecItemCopyMatching((__bridge CFDictionaryRef)q,&value);
    }
    if(status==errSecItemNotFound)return nil;if(status!=errSecSuccess){keyError(status,error);return nil;}
    return CFBridgingRelease(value);
}
BOOL Ath9kKeychainSave(NSData *ssid,NSData *password,NSError **error){
    NSDictionary *base=query(ssid);NSDictionary *attributes=@{(__bridge id)kSecValueData:password};
    OSStatus status=SecItemUpdate((__bridge CFDictionaryRef)base,(__bridge CFDictionaryRef)attributes);
    if(status==errSecItemNotFound){NSMutableDictionary *q=[base mutableCopy];[q addEntriesFromDictionary:attributes];
        q[(__bridge id)kSecAttrAccessible]=(__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
        q[(__bridge id)kSecAttrLabel]=@"Ath9k Connectivity — WPA2";status=SecItemAdd((__bridge CFDictionaryRef)q,NULL);}
    if(status!=errSecSuccess)keyError(status,error);return status==errSecSuccess;
}
BOOL Ath9kKeychainDelete(NSData *ssid,NSError **error){
    BOOL success=YES;
    for(NSDictionary *item in @[query(ssid),legacyWPA2Query(ssid)]){
        OSStatus status=SecItemDelete((__bridge CFDictionaryRef)item);
        if(status!=errSecSuccess&&status!=errSecItemNotFound){keyError(status,error);success=NO;}
    }
    return success;
}
