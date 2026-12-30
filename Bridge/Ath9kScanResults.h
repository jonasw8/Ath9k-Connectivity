#pragma once
#include "../Shared/Ath9kControlABI.h"
#include <stdbool.h>
#include <string.h>

// The kernel returns a rolling window of BSSIDs. Keep observations in the
// app, on the service queue. This is never sent back over the control ABI.
enum { Ath9kVisibleBSSLimit = 128, Ath9kScanGraceMs = 120000 };
typedef struct Ath9kScanResults {
    Ath9kControlBSS entries[Ath9kVisibleBSSLimit];
    size_t count;
    uint64_t minimumSeenMs;
    uint32_t scanSerial;
    char country[2];
    bool initialized, scanning;
} Ath9kScanResults;

static inline void Ath9kScanResultsAdd(Ath9kScanResults *list, const Ath9kControlBSS *b)
{
    if (b->seenMs < list->minimumSeenMs || b->ssidLength > sizeof(b->ssid)) return;
    const int tentative = (b->flags & Ath9kBSSChannelProvisional) != 0;
    size_t oldest = 0;
    for (size_t i = 0; i < list->count; ++i) {
        Ath9kControlBSS *known = &list->entries[i];
        if (memcmp(known->bssid, b->bssid, sizeof(b->bssid)) == 0) {
            if (tentative && !(known->flags & Ath9kBSSChannelProvisional) &&
                b->seenMs >= known->seenMs && b->seenMs - known->seenMs <= 30000) return;
            // Replace the whole observation. Never carry a name, channel
            // or security bits from a different advertisement.
            if (b->seenMs >= known->seenMs) *known = *b;
            return;
        }
        const int candidate = (known->flags & Ath9kBSSChannelProvisional) != 0;
        const int prior = (list->entries[oldest].flags & Ath9kBSSChannelProvisional) != 0;
        if (candidate != prior ? candidate : known->seenMs < list->entries[oldest].seenMs) oldest = i;
    }
    if (list->count < Ath9kVisibleBSSLimit) list->entries[list->count++] = *b;
    else if ((!tentative || (list->entries[oldest].flags & Ath9kBSSChannelProvisional)) &&
             b->seenMs > list->entries[oldest].seenMs) list->entries[oldest] = *b;
}

// Feed only replies validated by Ath9kClientCall. nowMs and seenMs both
// measure uptime, excluding sleep. Retunes can change generation per channel.
static inline void Ath9kScanResultsObserve(Ath9kScanResults *list, const Ath9kControlReply *r,
                                           uint32_t selector, uint32_t flags, uint64_t nowMs)
{
    if (r->networkCount > ATH9K_CONTROL_MAX_BSS) return;
    const bool newCountry = list->initialized && memcmp(list->country, r->country, 2) != 0;
    const bool refresh = (r->scanning && !list->scanning) ||
                         (list->initialized && r->scanSerial != list->scanSerial);
    memcpy(list->country, r->country, 2);
    list->initialized = true;
    list->scanning = r->scanning != 0;
    list->scanSerial = r->scanSerial;

    if (newCountry || r->phase == Ath9kSleeping || r->phase == Ath9kRadioError ||
        selector == Ath9kForget || selector == Ath9kCancelScan) {
        list->count = 0;
        list->minimumSeenMs = nowMs;
        return;
    }
    if (selector == Ath9kScan && !(flags & Ath9kScanBackground)) {
        // The app requested a full foreground scan. The driver just cleared
        // its own cache. Startup reconnection can only see this new scan.
        list->count = 0;
        list->minimumSeenMs = 0;
    } else if (refresh) {
        // An authenticator may have scanned just one channel. Retain recent
        // observations from the other channels. Age on searches, not on UI
        // ticks, so opening the panel later still shows the last results.
        const uint64_t cutoff = nowMs > Ath9kScanGraceMs ? nowMs - Ath9kScanGraceMs : 0;
        if (cutoff > list->minimumSeenMs) list->minimumSeenMs = cutoff;
        for (size_t i = 0; i < list->count;) {
            if (list->entries[i].seenMs < list->minimumSeenMs)
                list->entries[i] = list->entries[--list->count];
            else ++i;
        }
    }
    for (size_t i = 0; i < r->networkCount; ++i) Ath9kScanResultsAdd(list, &r->networks[i]);
}

/* A reset, cancellation or country change invalidates the remaining pages. */
static inline bool Ath9kScanPageMatches(const Ath9kControlReply *first,const Ath9kControlReply *next)
{
    return first->generation==next->generation&&first->requestSerial==next->requestSerial&&
        first->scanSerial==next->scanSerial&&first->scanning==next->scanning&&
        !memcmp(first->country,next->country,2)&&next->networkCount<=ATH9K_CONTROL_MAX_BSS;
}
