#include "Ath9kAdvancedClient.h"
#include <string.h>
#include <stdio.h>
#ifdef __APPLE__
#include <IOKit/IOKitLib.h>
#include <mach/mach.h>
#endif
void Ath9kAdvancedInit(Ath9kAdvancedRequest *q,unsigned operation){memset(q,0,sizeof(*q));q->version=ATH9K_ADVANCED_ABI;q->size=sizeof(*q);q->operation=operation;q->powerLimitTwiceDb=40;}
int Ath9kAdvancedCall(Ath9kAdvancedClient *c,Ath9kAdvancedRequest *q,Ath9kAdvancedReply *reply){
    if(!c||!c->connection||!q||!reply)return -1;
    c->lastIOError=c->errorStage=0;
    q->token=c->token;q->association=c->association;q->generation=c->generation;
    memset(reply,0,sizeof(*reply));
#ifdef __APPLE__
    size_t size=sizeof(*reply);
    int status=IOConnectCallStructMethod(c->connection,ATH9K_ADVANCED_SELECTOR,q,sizeof(*q),reply,&size);
    if(status!=KERN_SUCCESS||size!=sizeof(*reply)){
        memset(reply,0,sizeof(*reply));
        if(status==kIOReturnNotAttached||status==kIOReturnNoDevice)Ath9kAdvancedClose(c);
        c->lastIOError=(uint32_t)status;c->errorStage=status==KERN_SUCCESS?4:3;
        return -1;
    }
#else
    /* Host builds validate the backend and protocols; no hardware transport. */
    return -1;
#endif
    if(reply->version!=ATH9K_ADVANCED_ABI||reply->size!=sizeof(*reply)||reply->dataLength>ATH9K_ADVANCED_FRAME||
       reply->ssidLength>32||(reply->channel&&!Ath9kChannelBit(reply->channel))||
       (reply->channel>Ath9kChannels2GHz&&!(reply->capabilities&Ath9kCap5GHz))||
       reply->eventType>Ath9kEventChannelChanged){memset(reply,0,sizeof(*reply));c->errorStage=4;return -1;}
    /* Queued events carry their original generation/association. Never let an
       old event overwrite the current mutation fence. Query before writes. */
    if(q->operation!=Ath9kAdvEvent){c->token=reply->token;c->association=reply->association;c->generation=reply->generation;}
    return 0;
}
int Ath9kAdvancedReadChannelPlan(Ath9kAdvancedClient *c,Ath9kChannelPlan *plan){
    if(!c||!c->connection||!plan)return -1;
    memset(plan,0,sizeof(*plan));
#ifdef __APPLE__
    size_t size=sizeof(*plan);
    const int result=IOConnectCallStructMethod(c->connection,ATH9K_CHANNEL_PLAN_SELECTOR,NULL,0,plan,&size);
    if(result==KERN_SUCCESS&&Ath9kChannelPlanValid(plan,size,c->generation))return 0;
#endif
    memset(plan,0,sizeof(*plan));
    return -1;
}
int Ath9kAdvancedOpen(Ath9kAdvancedClient *c,Ath9kAdvancedReply *reply){
    memset(c,0,sizeof(*c));
#ifdef __APPLE__
    io_service_t service=IOServiceGetMatchingService(kIOMasterPortDefault,IOServiceMatching("Ath9kPCIDevice"));
    if(!service){c->errorStage=1;c->lastIOError=kIOReturnNoDevice;fprintf(stderr,"ATH9K-AUTH-ERROR %u %08x\n",c->errorStage,c->lastIOError);return -1;}
    io_connect_t connection=0;int status=IOServiceOpen(service,mach_task_self(),ATH9K_CONTROL_TYPE,&connection);IOObjectRelease(service);
    if(status!=KERN_SUCCESS){c->errorStage=2;c->lastIOError=(uint32_t)status;fprintf(stderr,"ATH9K-AUTH-ERROR %u %08x\n",c->errorStage,c->lastIOError);return -1;}
    c->connection=connection;
#endif
    Ath9kAdvancedRequest q;Ath9kAdvancedInit(&q,Ath9kAdvAcquire);
    if(Ath9kAdvancedCall(c,&q,reply)){
        const uint32_t status=c->lastIOError,stage=c->errorStage;
        Ath9kAdvancedClose(c);c->lastIOError=status;c->errorStage=stage;
        fprintf(stderr,"ATH9K-AUTH-ERROR %u %08x\n",stage,status);return -1;
    }return 0;
}
void Ath9kAdvancedClose(Ath9kAdvancedClient *c){
#ifdef __APPLE__
    if(c->connection)IOServiceClose(c->connection);
#endif
    memset(c,0,sizeof(*c));
}
