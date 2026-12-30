#pragma once
#include <stdint.h>
#include "../Shared/Ath9kAdvancedABI.h"
typedef struct { uint32_t connection,token,association,generation,lastIOError,errorStage; } Ath9kAdvancedClient;
void Ath9kAdvancedInit(Ath9kAdvancedRequest *q,unsigned operation);
int Ath9kAdvancedOpen(Ath9kAdvancedClient *c,Ath9kAdvancedReply *reply);
int Ath9kAdvancedCall(Ath9kAdvancedClient *c,Ath9kAdvancedRequest *q,Ath9kAdvancedReply *reply);
int Ath9kAdvancedReadChannelPlan(Ath9kAdvancedClient *,Ath9kChannelPlan *);
void Ath9kAdvancedClose(Ath9kAdvancedClient *c);
