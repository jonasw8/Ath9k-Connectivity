#include "includes.h"
#include "common.h"
#include "common/defs.h"
#include "l2_packet.h"
#include <assert.h>
static int fail_alloc;
void *os_zalloc(size_t n){return fail_alloc?NULL:calloc(1,n);}
static void receive(void *ctx,const u8 *src,const u8 *data,size_t n){(void)ctx;(void)src;(void)data;(void)n;assert(0);}
int main(void){
    u8 mac[6]={2,3,4,5,6,7},copy[6];const u8 expected[6]={2,3,4,5,6,7};
    struct l2_packet_data *l2=l2_packet_init("en4",mac,ETH_P_EAPOL,NULL,NULL,0);assert(l2);
    memset(mac,0,sizeof(mac));assert(!l2_packet_get_own_addr(l2,copy)&&!memcmp(copy,expected,6));
    assert(l2_packet_get_own_addr(NULL,copy)<0&&l2_packet_get_own_addr(l2,NULL)<0);
    assert(l2_packet_send(l2,expected,ETH_P_EAPOL,expected,6)<0);l2_packet_deinit(l2);l2_packet_deinit(NULL);
    assert(!l2_packet_init("en4",mac,ETH_P_EAPOL,NULL,NULL,0));
    assert(!l2_packet_init("en4",NULL,ETH_P_EAPOL,NULL,NULL,0));
    mac[0]=1;assert(!l2_packet_init("en4",mac,ETH_P_EAPOL,NULL,NULL,0));
    memset(mac,255,6);assert(!l2_packet_init("en4",mac,ETH_P_EAPOL,NULL,NULL,0));
    assert(!l2_packet_init(NULL,expected,ETH_P_EAPOL,NULL,NULL,0));
    assert(!l2_packet_init("",expected,ETH_P_EAPOL,NULL,NULL,0));
    assert(!l2_packet_init("en4",expected,0x800,NULL,NULL,0));
    assert(!l2_packet_init("en4",expected,ETH_P_EAPOL,receive,NULL,0));
    assert(!l2_packet_init("en4",expected,ETH_P_EAPOL,NULL,NULL,1));
    assert(!l2_packet_init_bridge("bridge0","en4",expected,ETH_P_EAPOL,NULL,NULL,0));
    fail_alloc=1;assert(!l2_packet_init("en4",expected,ETH_P_EAPOL,NULL,NULL,0));
    puts("L2 identity: exact driver MAC copy/lifetime; invalid addresses, absent identity, unexpected socket/bridge paths and allocation failure rejected; no fake transmit success");
    return 0;
}
