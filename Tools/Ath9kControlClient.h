#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <IOKit/IOKitLib.h>
#include "../Shared/Ath9kControlABI.h"
typedef struct Ath9kClient {io_connect_t connection;uint32_t generation;char interfaceName[16];} Ath9kClient;
kern_return_t Ath9kClientOpen(Ath9kClient *client);
void Ath9kClientClose(Ath9kClient *client);
bool Ath9kClientRequiresPowerCycle(const Ath9kClient *,const Ath9kControlReply *);
kern_return_t Ath9kClientCall(Ath9kClient *,uint32_t,Ath9kControlRequest *,Ath9kControlReply *);
kern_return_t Ath9kClientReadLinkInfo(Ath9kClient *,const Ath9kControlReply *,Ath9kLinkInfo *);
kern_return_t Ath9kClientReadChannelPlan(Ath9kClient *,Ath9kChannelPlan *);
void Ath9kRequestInit(Ath9kControlRequest *);
uint32_t Ath9kNativeConnectFlags(uint32_t capabilities,bool requestPowerSave,bool requestAMSDU);
uint32_t Ath9kNativeChannelWidth(unsigned channel,uint32_t advertised);
int Ath9kParseBSSID(const char *,uint8_t out[6]);
int Ath9kDerivePMK(const uint8_t *ssid,size_t ssidLength,const char *password,size_t passwordLength,uint8_t out[32]);
void Ath9kWipe(void *,size_t);
