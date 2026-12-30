#import <Foundation/Foundation.h>
#import "../Tools/Ath9kControlClient.h"
NSString *Ath9kSSIDString(const uint8_t *,size_t);
NSString *Ath9kBSSIDString(const uint8_t *);
NSArray *Ath9kNetworkDictionaries(const Ath9kControlBSS *entries, size_t count);
NSDictionary *Ath9kReplyDictionary(const Ath9kControlReply *);
NSError *Ath9kControlError(kern_return_t);
NSData *Ath9kKeychainRead(NSData *ssid,NSError **);
BOOL Ath9kKeychainSave(NSData *ssid,NSData *password,NSError **);
BOOL Ath9kKeychainDelete(NSData *ssid,NSError **);
