#include "../Bridge/Ath9kScanResults.h"
#include <assert.h>
#include <stdio.h>

static Ath9kControlBSS point(uint8_t id, uint64_t time)
{
    Ath9kControlBSS b = {
        .seenMs = time, .channel = 1 + id % 13, .security = Ath9kWPA2PSK,
        .flags = Ath9kBSSRSN | Ath9kBSSCCMP | Ath9kBSSRSNPairwiseCCMP |
                 Ath9kBSSRSNGroupCCMP | Ath9kBSSRSNPSK,
        .bssid = {2, 0, 0, 0, 0, id}, .ssid = {'A','P'}, .ssidLength = 2
    };
    if (!id) {
        b.security = Ath9kUnsupportedSecurity;
        b.flags = Ath9kBSSRSN | Ath9kBSSCCMP | Ath9kBSSRSNPairwiseCCMP |
                  Ath9kBSSRSNGroupTKIP | Ath9kBSSTKIP;
        memcpy(b.ssid, "Mixed", 5);
        b.ssidLength = 5;
    }
    return b;
}

static const Ath9kControlBSS *find(const Ath9kScanResults *list, uint8_t id)
{
    for (size_t i = 0; i < list->count; ++i)
        if (list->entries[i].bssid[5] == id) return &list->entries[i];
    return NULL;
}

static void rollingWindow(void)
{
    Ath9kScanResults list = {0};
    Ath9kControlReply r = {.country = {'B','R'}, .requestSerial = 3, .scanSerial = 9,
                           .scanning = 1, .phase = Ath9kPreparing};
    Ath9kScanResultsObserve(&list, &r, Ath9kScan, Ath9kScanActive, 200000);
    r.phase = Ath9kScanning;
    for (unsigned i = 0; i < 48; ++i) {
        r.networks[i % ATH9K_CONTROL_MAX_BSS] = point(i, 200100 + i * 20);
        if (i < ATH9K_CONTROL_MAX_BSS) ++r.networkCount;
        if (i % 5 == 4) {
            ++r.generation;
            Ath9kScanResultsObserve(&list, &r, Ath9kGetStatus, 0, 200100 + i * 20);
        }
    }
    r.scanning = 0;
    r.phase = Ath9kIdle;
    ++r.scanSerial;
    Ath9kScanResultsObserve(&list, &r, Ath9kGetStatus, 0, 202000);
    assert(r.networkCount == 32 && r.networks[0].bssid[5] == 32);
    assert(list.count == 48 && find(&list, 47));
    const Ath9kControlBSS *mixed = find(&list, 0);
    assert(mixed && mixed->security == Ath9kUnsupportedSecurity);
    assert(mixed->ssidLength == 5 && !memcmp(mixed->ssid, "Mixed", 5));
    assert((mixed->flags & Ath9kBSSRSNPairwiseCCMP) && (mixed->flags & Ath9kBSSRSNGroupTKIP));
    assert(!(mixed->flags & Ath9kBSSRSNPSK));

    // The external authenticator now clears the driver window for its
    // initial single-channel scan. Keep the other results in the panel.
    r.scanning = 1;
    r.phase = Ath9kPreparing;
    ++r.requestSerial;
    r.networkCount = 0;
    Ath9kScanResultsObserve(&list, &r, Ath9kGetStatus, 0, 203000);
    assert(list.count == 48);
    ++r.scanSerial;
    r.phase = Ath9kConnected;
    r.scanning = 0;
    r.networkCount = 1;
    r.networks[0] = point(12, 204000);
    r.networks[0].rssi = -42;
    Ath9kScanResultsObserve(&list, &r, Ath9kGetStatus, 0, 204000);
    assert(list.count == 48 && find(&list, 0) && find(&list, 12)->rssi == -42);
    for (unsigned i = 0; i < 150; ++i)
        Ath9kScanResultsObserve(&list, &r, Ath9kGetStatus, 0, 205000 + i * 1000);
    assert(list.count == 48);
    // An old cached row is not new evidence on a later background refresh.
    r.networks[1] = point(50, 355000);
    r.networkCount = 2;
    r.scanning = 1;
    Ath9kScanResultsObserve(&list, &r, Ath9kScan, Ath9kScanBackground, 355000);
    assert(list.count == 1 && find(&list, 50));
    // A foreground scan always starts clean, including on app startup.
    r.networkCount = 0;
    ++r.requestSerial;
    Ath9kScanResultsObserve(&list, &r, Ath9kScan, 0, 356000);
    assert(list.count == 0);
}

static void changesAndBounds(void)
{
    Ath9kScanResults list = {0};
    Ath9kControlReply r = {.country = {'B','R'}, .networkCount = 1};
    r.networks[0] = point(0, 900);
    Ath9kScanResultsObserve(&list, &r, Ath9kGetStatus, 0, 1000);
    Ath9kControlBSS b = point(7, 1001);
    b.bssid[5] = 0;
    b.ssidLength = 0;
    memset(b.ssid, 0, sizeof(b.ssid));
    b.channel = 36;
    Ath9kScanResultsAdd(&list, &b);
    Ath9kScanResultsAdd(&list, &r.networks[0]);
    assert(list.count == 1 && !list.entries[0].ssidLength && list.entries[0].channel == 36);
    assert(list.entries[0].flags == b.flags && list.entries[0].security == Ath9kWPA2PSK);
    for (unsigned i = 1; i <= Ath9kVisibleBSSLimit + 1; ++i) {
        b = point(i, 1500 + i);
        Ath9kScanResultsAdd(&list, &b);
    }
    assert(list.count == Ath9kVisibleBSSLimit && !find(&list, 0) && !find(&list, 1));
    assert(find(&list, 2) && find(&list, Ath9kVisibleBSSLimit + 1));
    Ath9kScanResultsObserve(&list, &r, Ath9kGetStatus, 0, 1700);
    assert(!find(&list, 0));
    memcpy(r.country, "00", 2);
    Ath9kScanResultsObserve(&list, &r, Ath9kGetStatus, 0, 1800);
    assert(!list.count);
    const unsigned resets[] = {Ath9kCancelScan, Ath9kForget, Ath9kGetStatus, Ath9kGetStatus};
    const unsigned phases[] = {Ath9kScanning, Ath9kIdle, Ath9kSleeping, Ath9kRadioError};
    for (unsigned i = 0; i < 4; ++i) {
        const unsigned t = 2000 + i * 10;
        r.networks[0] = point(1, t);
        r.phase = Ath9kIdle;
        Ath9kScanResultsObserve(&list, &r, Ath9kGetStatus, 0, t);
        assert(list.count == 1);
        r.phase = phases[i];
        Ath9kScanResultsObserve(&list, &r, resets[i], 0, t + 1);
        r.phase = Ath9kIdle;
        Ath9kScanResultsObserve(&list, &r, Ath9kGetStatus, 0, t + 2);
        assert(!list.count);
    }
}

int main(void)
{
    Ath9kControlReply first={0},second={0};
    first.generation=2;first.requestSerial=7;first.scanSerial=8;
    first.country[0]='B';first.country[1]='R';second=first;
    assert(Ath9kScanPageMatches(&first,&second));
    Ath9kControlRequest q={0};Ath9kRequestScanPage(&q,&first,3);
    assert(Ath9kReadScanPage(&q,Ath9kGetStatus,2,8,7,"BR")==3);
    assert(Ath9kReadScanPage(&q,Ath9kGetStatus,2,9,7,"BR")==-2);
    second.requestSerial++;assert(!Ath9kScanPageMatches(&first,&second));
    second=first;second.country[0]='C';assert(!Ath9kScanPageMatches(&first,&second));
    second=first;second.scanning=1;assert(!Ath9kScanPageMatches(&first,&second));
    Ath9kScanResults list={0};
    Ath9kControlBSS provisional=point(7,10);
    provisional.flags|=Ath9kBSSChannelProvisional;
    Ath9kScanResultsAdd(&list,&provisional);
    assert(find(&list,7)->flags&Ath9kBSSChannelProvisional);
    Ath9kControlBSS confirmed=point(7,11);confirmed.channel=1;
    Ath9kScanResultsAdd(&list,&confirmed);provisional.seenMs=100;
    Ath9kScanResultsAdd(&list,&provisional);
    assert(list.count==1&&find(&list,7)->channel==1);
    provisional.seenMs=30012;Ath9kScanResultsAdd(&list,&provisional);
    assert(find(&list,7)->flags&Ath9kBSSChannelProvisional);
    rollingWindow();
    changesAndBounds();
    puts("Scan list passed (48 BSSIDs, mixed CCMP/TKIP, targeted scan, refresh, bounds and invalidation)");
    return 0;
}
