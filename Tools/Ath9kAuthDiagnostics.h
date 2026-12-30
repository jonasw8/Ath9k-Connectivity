#pragma once
#include <stddef.h>
#include <stdint.h>
typedef struct {
    uint32_t cause,ioStatus,priority;
    uint32_t runtimeState,operation,operationStatus;
    uint32_t identity,authenticated;
    uint32_t scans,authRequests,authReady,authResponses,associationResponses;
    uint32_t longestScanMs,longestRadioPreparationMs,longestAuthAndAssociationMs;
    uint32_t saeCommitRequests,saeConfirmRequests,saeRetries;
    uint32_t saeCommitACK,saeCommitNoACK,saeConfirmACK,saeConfirmNoACK;
    uint32_t saeLastRXTransaction,saeLastRXStatus;
    size_t used;
    unsigned dropping;
    char line[512];
} Ath9kAuthDiagnostic;
void Ath9kAuthDiagnosticReset(Ath9kAuthDiagnostic *state);
void Ath9kAuthDiagnosticFeed(Ath9kAuthDiagnostic *state,const void *bytes,size_t length);
const char *Ath9kAuthDiagnosticDetail(const Ath9kAuthDiagnostic *state);
const char *Ath9kAuthDiagnosticState(const Ath9kAuthDiagnostic *state);
