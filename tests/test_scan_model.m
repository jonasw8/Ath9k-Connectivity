// Exercise the same Objective-C conversion used by the status panel on macOS.
#import "../Bridge/Ath9kModel.h"
#import "../Bridge/Ath9kScanResults.h"
#include <assert.h>
#include <stdio.h>

int main(void) {
    @autoreleasepool {
        Ath9kControlReply reply = {0};
        Ath9kScanResults list = {0};
        reply.powerLimitTwiceDb = 10;
        NSDictionary *powerReply = Ath9kReplyDictionary(&reply);
        assert([powerReply[@"profilePowerLimitTwiceDb"] unsignedIntValue] == 10);
        assert(!powerReply[@"requestedPowerLimitTwiceDb"]);
        reply.networkCount = 1;
        Ath9kControlBSS *b = reply.networks;
        b->channel = 2;
        b->bssid[0] = 2;
        b->ssidLength = 5;
        memcpy(b->ssid, "Mixed", 5);
        b->security = Ath9kUnsupportedSecurity;
        b->flags = Ath9kBSSRSN | Ath9kBSSCCMP | Ath9kBSSRSNPairwiseCCMP |
                   Ath9kBSSTKIP | Ath9kBSSRSNGroupTKIP;
        b->seenMs = 100;
        Ath9kScanResultsObserve(&list,&reply,Ath9kGetStatus,0,100);
        b->security = Ath9kWPA2PSK;
        b->flags = Ath9kBSSRSN | Ath9kBSSCCMP | Ath9kBSSRSNPairwiseCCMP |
                   Ath9kBSSRSNGroupCCMP | Ath9kBSSRSNPSK;
        for (unsigned i = 1; i < 48; ++i) {
            b->bssid[5] = (uint8_t)i;
            ++b->seenMs;
            Ath9kScanResultsObserve(&list,&reply,Ath9kGetStatus,0,b->seenMs);
        }
        NSArray *networks = Ath9kNetworkDictionaries(list.entries,list.count);
        assert(networks.count == 48);
        NSDictionary *mixed = networks[0];
        assert([mixed[@"ssid"] isEqualToString:@"Mixed"]);
        assert([mixed[@"security"] unsignedIntValue] == Ath9kUnsupportedSecurity);
        assert([mixed[@"rsnPairwiseCCMP"] boolValue] && [mixed[@"rsnGroupTKIP"] boolValue]);
        assert(![mixed[@"rsnPSK"] boolValue]);
        NSString *details = mixed[@"advertisedProtection"];
        assert([details containsString:@"CCMP"] && [details containsString:@"TKIP"]);
        NSArray *raw = Ath9kReplyDictionary(&reply)[@"networks"];
        assert(raw.count == 1 && [raw[0] isEqual:networks.lastObject]);
        assert([raw[0][@"rsnPSK"] boolValue] && ![raw[0][@"rsnGroupTKIP"] boolValue]);
        puts("macOS: visible and raw lists, names, CCMP/TKIP and security flags passed");
    }
    return 0;
}
