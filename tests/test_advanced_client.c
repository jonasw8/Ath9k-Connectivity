#include "../Supplicant/Ath9kAdvancedClient.h"
#include <IOKit/IOKitLib.h>
#include <assert.h>
#include <string.h>
#include <stdio.h>
static unsigned mode=0,closes=0;
CFMutableDictionaryRef IOServiceMatching(const char *name){assert(!strcmp(name,"Ath9kPCIDevice"));return (void *)1;}
io_service_t IOServiceGetMatchingService(mach_port_t port,CFMutableDictionaryRef dict){(void)port;assert(dict==(void *)1);return mode==5?0:11;}
kern_return_t IOServiceOpen(io_service_t service,mach_port_t task,uint32_t type,io_connect_t *out){assert(service==11&&task==55&&type==ATH9K_CONTROL_TYPE);*out=22;return mode==6?(kern_return_t)0xe00002c1U:0;}
kern_return_t IOServiceClose(io_connect_t c){assert(c==22);++closes;return 0;}
kern_return_t IOObjectRelease(io_object_t o){assert(o==11);return 0;}
uint32_t mach_task_self(void){return 55;}
kern_return_t IOConnectCallStructMethod(io_connect_t c,uint32_t selector,const void *in,size_t input,void *out,size_t *length){
 if(selector==ATH9K_CHANNEL_PLAN_SELECTOR){
  assert(c==22&&!in&&!input&&*length==sizeof(Ath9kChannelPlan));
  Ath9kChannelPlan *plan=out;memset(plan,0,sizeof(*plan));
  plan->version=ATH9K_CHANNEL_PLAN_ABI;plan->size=sizeof(*plan);
  plan->generation=mode==8?10:9;plan->bandCapabilities=Ath9kBand5GHzHT20;
  plan->rxMask=Ath9kChannelBit(52)|Ath9kChannelBit(149);
  plan->txMask=Ath9kChannelBit(149)|(mode==9?Ath9kChannelBit(36):0);
  return 0;
 }
 assert(c==22&&selector==7&&input==sizeof(Ath9kAdvancedRequest)&&*length==sizeof(Ath9kAdvancedReply));
 const Ath9kAdvancedRequest *q=in;assert(q->version==ATH9K_ADVANCED_ABI&&q->size==input);
 Ath9kAdvancedReply *r=out;memset(r,0,sizeof(*r));r->version=ATH9K_ADVANCED_ABI;r->size=sizeof(*r);r->token=7;r->association=3;r->generation=9;r->channel=1;
 if(q->operation!=Ath9kAdvAcquire)assert(q->token==7&&q->association==3&&q->generation==9);
 if(mode==1)--*length;
 if(mode==2)r->dataLength=2305;
 if(mode==3){r->generation=1;r->association=1;r->eventType=Ath9kEventBSS;}
 if(mode==4)return kIOReturnNotAttached;
 if(mode==7)return (kern_return_t)0xe00002d5U;
 return 0;
}
int main(void){Ath9kAdvancedClient c;Ath9kAdvancedReply reply;assert(!Ath9kAdvancedOpen(&c,&reply)&&c.token==7&&c.association==3&&c.generation==9);
 Ath9kAdvancedRequest q;Ath9kAdvancedInit(&q,Ath9kAdvQuery);assert(!Ath9kAdvancedCall(&c,&q,&reply));
 Ath9kChannelPlan plan;
 assert(!Ath9kAdvancedReadChannelPlan(&c,&plan)&&plan.txMask==Ath9kChannelBit(149));
 for(mode=8;mode<=9;++mode)assert(Ath9kAdvancedReadChannelPlan(&c,&plan)==-1&&!plan.txMask);
 for(mode=1;mode<=2;++mode){memset(&reply,0xa5,sizeof(reply));assert(Ath9kAdvancedCall(&c,&q,&reply)==-1);
  for(size_t i=0;i<sizeof(reply);++i)assert(!((const unsigned char *)&reply)[i]);}
 mode=3;Ath9kAdvancedInit(&q,Ath9kAdvEvent);assert(!Ath9kAdvancedCall(&c,&q,&reply));assert(c.generation==9&&c.association==3);
 mode=4;assert(Ath9kAdvancedCall(&c,&q,&reply)==-1&&!c.connection&&closes==1);Ath9kAdvancedClose(&c);assert(closes==1);
 const unsigned modes[]={5,6,7,1,2,4},stages[]={1,2,3,4,4,3};
 const uint32_t status[]={kIOReturnNoDevice,0xe00002c1U,0xe00002d5U,0,0,kIOReturnNotAttached};
 for(unsigned i=0;i<6;++i){mode=modes[i];closes=0;
  assert(Ath9kAdvancedOpen(&c,&reply)==-1&&!c.connection&&c.errorStage==stages[i]&&c.lastIOError==status[i]);
  assert(closes==(mode==5||mode==6?0U:1U));Ath9kAdvancedClose(&c);assert(!c.errorStage&&!c.lastIOError);
 }
 mode=0;assert(!Ath9kAdvancedOpen(&c,&reply)&&!c.errorStage&&!c.lastIOError);Ath9kAdvancedClose(&c);
 puts("Advanced C transport: actual UserClient type, selector/layout, stale-event fences, failed reply zeroing and terminal close passed");
}
