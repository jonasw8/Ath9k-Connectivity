/* MAC identity for the Ath9kMac IOUserClient control-port backend.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "includes.h"
#include "common.h"
#include "common/defs.h"
#include "l2_packet.h"

struct l2_packet_data { u8 own_addr[ETH_ALEN]; };

struct l2_packet_data *l2_packet_init(
    const char *ifname,const u8 *own_addr,unsigned short protocol,
    void (*rx_callback)(void *,const u8 *,const u8 *,size_t),
    void *rx_callback_ctx,int l2_hdr)
{
    (void)rx_callback_ctx;
    /* Both EAPOL directions belong to the authenticated IOUserClient.
     * This module only supplies the driver MAC to the upstream SME/KDF.
     * Refuse a socket fallback rather than pretending it can receive/send. */
    u8 any=0;
    if(own_addr)for(unsigned i=0;i<ETH_ALEN;++i)any|=own_addr[i];
    if(!ifname||!ifname[0]||!own_addr||!any||(own_addr[0]&1)||
       protocol!=ETH_P_EAPOL||rx_callback||l2_hdr){
        fprintf(stderr,"ATH9K-AUTH-IDENTITY 2\n");return NULL;
    }
    struct l2_packet_data *l2=os_zalloc(sizeof(*l2));if(!l2)return NULL;
    os_memcpy(l2->own_addr,own_addr,ETH_ALEN);
    fprintf(stderr,"ATH9K-AUTH-IDENTITY 1\n");
    return l2;
}
struct l2_packet_data *l2_packet_init_bridge(
    const char *br_ifname,const char *ifname,const u8 *own_addr,
    unsigned short protocol,void (*rx_callback)(void *,const u8 *,const u8 *,size_t),
    void *rx_callback_ctx,int l2_hdr)
{
    (void)br_ifname;(void)ifname;(void)own_addr;(void)protocol;
    (void)rx_callback;(void)rx_callback_ctx;(void)l2_hdr;return NULL;
}
void l2_packet_deinit(struct l2_packet_data *l2){os_free(l2);}
int l2_packet_get_own_addr(struct l2_packet_data *l2,u8 *addr)
{
    if(!l2||!addr)return -1;
    os_memcpy(addr,l2->own_addr,ETH_ALEN);return 0;
}
int l2_packet_send(struct l2_packet_data *l2,const u8 *dst_addr,u16 proto,const u8 *buf,size_t len)
{
    (void)l2;(void)dst_addr;(void)proto;(void)buf;(void)len;return -1;
}
int l2_packet_get_ip_addr(struct l2_packet_data *l2,char *buf,size_t len)
{
    (void)l2;(void)buf;(void)len;return -1;
}
void l2_packet_notify_auth_start(struct l2_packet_data *l2){(void)l2;}
int l2_packet_set_packet_filter(struct l2_packet_data *l2,enum l2_packet_filter_type type)
{
    (void)l2;(void)type;return -1;
}
