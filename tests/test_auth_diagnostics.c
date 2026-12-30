#include "../Tools/Ath9kAuthDiagnostics.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static void feed(Ath9kAuthDiagnostic *s,const char *line){Ath9kAuthDiagnosticFeed(s,line,strlen(line));}
int main(void){
    Ath9kAuthDiagnostic s;Ath9kAuthDiagnosticReset(&s);
    const char *trace="sae_password=DO_NOT_EXPOSE\npassword=DO_NOT_EXPOSE\nATH9K-AUTH-ERROR 2 e00002c1\nFailed to initialize driver interface\n";
    for(size_t i=0;i<strlen(trace);++i)Ath9kAuthDiagnosticFeed(&s,trace+i,1);
    assert(s.cause==2&&s.ioStatus==0xe00002c1&&s.used==0);
    assert(!strstr(Ath9kAuthDiagnosticDetail(&s),"DO_NOT_EXPOSE"));
    for(size_t i=0;i<sizeof(s.line);++i)assert(!s.line[i]);
    Ath9kAuthDiagnosticReset(&s);
    const char *frames="ATH9K-AUTH-FRAME Q 0003 0001 007e\nATH9K-AUTH-FRAME A 0003 0001 007e\n"
        "ATH9K-AUTH-FRAME R 0003 0001 007e\nATH9K-AUTH-FRAME Q 0003 0002 0000\n"
        "ATH9K-AUTH-FRAME N 0003 0002 0000\nATH9K-AUTH-FRAME T 0003 0002 0000\nATH9K-AUTH-FRAME A 0003 0002 0000\n";
    for(size_t i=0;i<strlen(frames);++i)Ath9kAuthDiagnosticFeed(&s,frames+i,1);
    assert(s.saeCommitRequests==1&&s.saeConfirmRequests==2&&s.saeRetries==1);
    assert(s.saeCommitACK==1&&!s.saeCommitNoACK&&s.saeConfirmACK==1&&s.saeConfirmNoACK==1);
    assert(s.saeLastRXTransaction==1&&s.saeLastRXStatus==126&&!s.cause);
    feed(&s,"ATH9K-AUTH-FRAME R 0003 0002 0000 SECRET\nATH9K-AUTH-FRAME A 000g 0002 0000\nATH9K-AUTH-FRAME X 0003 0002 0000\n");
    assert(s.saeLastRXTransaction==1&&s.saeConfirmACK==1);
    feed(&s,"ATH9K-AUTH-FRAME R 0000 0002 0000\n");assert(s.saeLastRXTransaction==1);
    feed(&s,"ATH9K-AUTH-FRAME R 0003 0002 0000\n");assert(s.saeLastRXTransaction==2&&!s.saeLastRXStatus);
    s.saeRetries=UINT32_MAX;feed(&s,"ATH9K-AUTH-FRAME T 0003 0002 0000\n");assert(s.saeRetries==UINT32_MAX);
    for(size_t i=0;i<sizeof(s.line);++i)assert(!s.line[i]);
    const char *messages[]={"Failed to read or parse configuration '/secret/path'.\n","Failed to initialize control interface '/private/tmp/secret'.\n","OpenSSL: Failed to initialize\n","Failed to initialize driver interface\n","Failed to initialize wpa_supplicant\n"};
    for(unsigned i=0;i<5;++i){Ath9kAuthDiagnosticReset(&s);feed(&s,messages[i]);assert(s.cause==i+5);assert(!strstr(Ath9kAuthDiagnosticDetail(&s),"secret"));}
    const char *bad[]={"ATH9K-AUTH-ERROR 2 e00002c1 SECRET\n","ATH9K-AUTH-ERROR 2 e00002c111\n","ATH9K-AUTH-ERROR 5 1234\n","password=ATH9K-AUTH-ERROR 2 e00002c1\n"};
    for(unsigned i=0;i<4;++i){Ath9kAuthDiagnosticReset(&s);feed(&s,bad[i]);assert(!s.cause);}
    Ath9kAuthDiagnosticReset(&s);char huge[8192];memset(huge,'x',sizeof(huge));Ath9kAuthDiagnosticFeed(&s,huge,sizeof(huge));
    feed(&s,"ATH9K-AUTH-ERROR 2 e00002c1\n");assert(!s.cause&&!s.used);
    feed(&s,"ATH9K-AUTH-ERROR 3 e00002d5\n");assert(s.cause==3&&s.ioStatus==0xe00002d5);
    Ath9kAuthDiagnosticReset(&s);feed(&s,"en4: Unsupported driver 'ath9kmac'\n");assert(s.cause==10);
    Ath9kAuthDiagnosticReset(&s);
    const char *runtime="ATH9K-AUTH-STATE 02\nATH9K-AUTH-STATE 03\nATH9K-AUTH-STATE 04\nATH9K-AUTH-STATE 05\nATH9K-AUTH-STATE 07\nATH9K-DRIVER-ERROR 03 e00002d5\n";
    for(size_t i=0;i<strlen(runtime);++i)Ath9kAuthDiagnosticFeed(&s,runtime+i,1);
    assert(s.runtimeState==7&&s.scans==1&&s.authRequests==1&&s.authReady==1&&s.authResponses==1&&s.associationResponses==1);
    assert(s.operation==4&&s.operationStatus==0xe00002d5&&!s.cause);
    feed(&s,"ATH9K-AUTH-STATE 03 SECRET\nATH9K-DRIVER-ERROR 03 e00002d5 SECRET\nATH9K-AUTH-STATE 99\nATH9K-DRIVER-ERROR 13 00000001\n");
    assert(s.runtimeState==7&&s.authRequests==1&&s.operationStatus==0xe00002d5);
    s.authReady=UINT32_MAX;feed(&s,"ATH9K-AUTH-STATE 04\n");assert(s.authReady==UINT32_MAX);
    const char *elapsed="ATH9K-AUTH-ELAPSED S 0000015e\nATH9K-AUTH-ELAPSED R 0000b467\n"
        "ATH9K-AUTH-ELAPSED A 00000123\nATH9K-AUTH-ELAPSED R 00000030\n";
    for(size_t i=0;i<strlen(elapsed);++i)Ath9kAuthDiagnosticFeed(&s,elapsed+i,1);
    feed(&s,"ATH9K-AUTH-ELAPSED R 0000b468 SECRET\nATH9K-AUTH-ELAPSED R 00000k00\nATH9K-AUTH-ELAPSED X ffffffff\n");
    assert(s.longestScanMs==350&&s.longestRadioPreparationMs==46183&&s.longestAuthAndAssociationMs==291);
    feed(&s,"en4: other message: CTRL-EVENT-CONNECTED - Connection to 02:01:02:03:04:05 completed [id=0]\n");
    assert(!s.authenticated);
    feed(&s,"en4: CTRL-EVENT-CONNECTED - Connection to 02:01:02:03:04:05 completed [id=0 id_str=]\n");
    assert(s.runtimeState==9&&s.authenticated);
    assert(!s.operation&&!s.operationStatus);
    feed(&s,"ATH9K-AUTH-STATE 08\nATH9K-AUTH-STATE 02\n");assert(s.authenticated);
    feed(&s,"en4: CTRL-EVENT-DISCONNECTED bssid=02:01:02:03:04:05 reason=3\n");assert(!s.authenticated);
    assert(!strstr(Ath9kAuthDiagnosticState(&s),"SECRET"));
    Ath9kAuthDiagnosticReset(&s);feed(&s,"ATH9K-AUTH-IDENTITY 1 SECRET\n");assert(!s.identity);
    feed(&s,"ATH9K-AUTH-IDENTITY 1\n");assert(s.identity==1&&!s.cause);
    feed(&s,"ATH9K-AUTH-IDENTITY 2\n");assert(s.identity==2&&s.cause==11);
    feed(&s,"ATH9K-AUTH-ERROR 2 e00002c1\nATH9K-AUTH-IDENTITY 2\n");assert(s.cause==2&&s.priority==100);
    for(size_t i=0;i<sizeof(s.line);++i)assert(!s.line[i]);
    puts("Authenticator diagnostics: bounded chunked input, exact IOKit stage/status, priority, malformed/oversized lines and no raw credential/path output passed");
}
