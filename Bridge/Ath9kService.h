#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN
// Every completion executes on the main queue. Kernel I/O, PBKDF2 and
// Keychain access execute on one private serial queue.
typedef void (^Ath9kReplyHandler)(NSDictionary<NSString *,id> * _Nullable,NSError * _Nullable);
@interface Ath9kService : NSObject
- (void)fetchStatusWithCompletion:(Ath9kReplyHandler)completion NS_SWIFT_NAME(status(completion:));
- (void)prepareCountryWithCompletion:(Ath9kReplyHandler)completion NS_SWIFT_NAME(prepareCountry(completion:));
- (void)scanWithCompletion:(Ath9kReplyHandler)completion NS_SWIFT_NAME(scan(completion:));
- (void)watchExternalScan NS_SWIFT_NAME(watchExternalScan());
- (void)connectNetwork:(NSDictionary<NSString *,id> *)network
              password:(NSString *)password remember:(BOOL)remember completion:(Ath9kReplyHandler)completion
              NS_SWIFT_NAME(connect(network:password:remember:completion:));
- (void)disconnectWithCompletion:(Ath9kReplyHandler)completion NS_SWIFT_NAME(disconnect(completion:));
- (void)cancelScanWithCompletion:(Ath9kReplyHandler)completion NS_SWIFT_NAME(cancelScan(completion:));
- (void)forgetSSID:(NSData *)ssid completion:(Ath9kReplyHandler)completion NS_SWIFT_NAME(forget(ssid:completion:));
- (void)shutdown;
@end
NS_ASSUME_NONNULL_END
