/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* Offline fixtures. No DNS, live routes, sockets or service configuration. */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include "tcp16.h"
#include "tcp16_store.h"
#include "tcp16_route.h"

static const int64_t now = 1798400000;
static t16_history a, b;
static t16_key one, two, three, six;

static void init(void) {
    memset(&a,0,sizeof a);
    memset(&b,0,sizeof b);
    t16_lines(&a, 101, 601);
    assert(t16_key_make(&a,&one,"a.Example.org","93.184.216.11",443,6,4,D2K_SHAPE_MODERN,0));
    assert(!strcmp(one.name,"a.example.org"));
    assert(t16_key_make(&a,&two,"b.example.org","93.184.216.15",443,6,4,D2K_SHAPE_MODERN,0));
    assert(t16_key_make(&a,&three,"a.example.org","93.184.217.19",443,6,4,D2K_SHAPE_MODERN,0));
    assert(t16_key_make(&a,&six,"a.example.org","2606:2800:220::11",443,6,6,D2K_SHAPE_MODERN,0));
}

static void isolation(void) {
    init();
    t16_key k;
    assert(!t16_key_make(&a,&k,"a.example.org","93.184.216.11",443,17,4,1,0));
    assert(!t16_key_make(&a,&k,"a.example.org","93.184.216.11",443,6,4,1,1));
    assert(!t16_key_make(&a,&k,"a.example.org","93.184.216.11",443,6,4,0,0));
    assert(!t16_key_make(&a,&k,"a.example.org","93.184.216.11",443,6,4,6,0));
    assert(!t16_key_make(&a,&k,"a.example.org","93.184.216.11",443,6,6,1,0));
    assert(!t16_key_make(&a,&k,"a.example.org","93.184.216.11",80,6,4,1,0));
    assert(!t16_key_make(&a,&k,"router.local","93.184.216.11",443,6,4,1,0));
    assert(!t16_key_make(&a,&k,"bad/name","93.184.216.11",443,6,4,1,0));
    const char *private[]={"127.0.0.1","0.1.2.3","192.168.23.1","10.0.1.2","169.254.169.254",
        "172.16.0.1","100.96.0.1","224.0.0.1","192.0.2.1","::1","::ffff:192.168.0.1",
        "fc00::1","fe80::f","2001:db8::1","ff02::1"};
    for(size_t i=0;i<sizeof private/sizeof *private;i++)
        assert(!t16_key_make(&a,&k,"a.example.org",private[i],443,6,strchr(private[i],':')?6:4,1,0));
    assert(t16_key_make(&a,&k,"a.example.org","93.184.216.11",443,6,4,2,0));
    t16_client(&a,&one,now,T16_STALL);
    assert(t16_next(&a,now) && !t16_find(&a,&k) && !t16_find(&a,&six));
    t16_lines(&a,102,601);
    assert(!t16_next(&a,now));
    t16_client(&a,&one,now+1,T16_PASS); /* old connection on other WAN */
    t16_lines(&a,101,601);
    assert(t16_next(&a,now+2) && !t16_find(&a,&one)->direct);
    t16_lines(&a,0,0);
    assert(!t16_key_make(&a,&k,"x.example.org","93.184.216.15",443,6,4,1,0));
    assert(!t16_next(&a,now+2));
}

static void independent(void) {
    init();
    assert(!t16_next(&a,now));
    t16_client(&a,&two,now,T16_SEEN);
    t16_client(&a,&two,now+1,T16_SEEN);
    t16_client(&a,&one,now+2,T16_SEEN);
    assert(!t16_next(&a,now+2)); /* popular but no problem */
    t16_client(&a,&one,now+3,T16_STALL);
    assert(t16_next(&a,now+4)==t16_find(&a,&one));
    d2k_vol_result v={.verdict=D2K_VOL_PASSED,.rx_direct_complete=1};
    t16_measure(&a,&one,&v,now+6);
    assert(t16_next(&a,now+7)==t16_find(&a,&two)); /* even after clean first */
    t16_client(&a,&two,now+7,T16_PASS);
    assert(!t16_next(&a,now+8)); /* observed transfer replaces active sample */
    assert(!t16_find(&a,&two)->rx_pass && !t16_find(&a,&two)->tx_pass);
    t16_key same_ip=two;
    memcpy(same_ip.addr,one.addr,16);
    t16_client(&a,&same_ip,now+9,T16_SEEN);
    assert(!t16_next(&a,now+9));
    t16_client(&a,&three,now+10,T16_STALL);
    assert(t16_next(&a,now+11)==t16_find(&a,&three));
    v=(d2k_vol_result){.rx_short=1,.rx_challenge=1,.rx_silent_after_handshake=1};
    t16_measure(&a,&three,&v,now+12);
    const t16_row *r=t16_find(&a,&three);
    assert(r && !r->rx_pass && !r->rx_cut && !r->tx_pass && !r->tx_cut);
    assert(r->retry>now+12 && !t16_next(&a,now+13));
    int64_t again=r->retry;
    assert(t16_next(&a,again)==r);
    t16_measure(&a,&three,&v,again);
    assert(r->retry-again>again-(now+12));
    assert(!t16_next(&a,now+T16_MAX_AGE+200));
}

static void outcomes(void) {
    init();
    t16_client(&a,&one,now,T16_STALL);
    d2k_vol_result v={.verdict=D2K_VOL_PASSED,.rx_cut=1};
    t16_measure(&a,&one,&v,now+1);
    const t16_row *r=t16_find(&a,&one);
    assert(r && r->rx_cut==now+1 && r->tx_pass==now+1 && !r->rx_pass);
    t16_confirm(&a,&one,"winner",T16_RX,now+2);
    assert(t16_rank(&a,&one,"a.example.org","winner",T16_RX,now+3)==2);
    assert(t16_rank(&a,&two,"a.example.org","winner",T16_RX,now+3)==1);
    assert(!t16_rank(&a,&two,"other.example.org","winner",T16_RX,now+3));
    assert(!t16_rank(&a,&two,"a.example.org","winner",T16_TX,now+3));
    assert(!t16_rank(&a,&three,"a.example.org","winner",T16_RX,now+3));
    assert(!t16_rank(&a,&six,"a.example.org","winner",T16_RX,now+3));
    t16_key other=one; other.shape=2;
    assert(!t16_rank(&a,&other,"a.example.org","winner",T16_RX,now+3));
    t16_measure(&a,&one,&(d2k_vol_result){0},now+5);
    assert(t16_rank(&a,&one,"a.example.org","winner",T16_RX,now+6)==2);
    t16_measure(&a,&one,&(d2k_vol_result){.verdict=D2K_VOL_CUT,.rx_direct_complete=1},now+7);
    assert(r->rx_pass==now+7 && r->rx_cut==now+1 && r->tx_cut==now+7 && r->tx_pass==now+1);
    assert(!t16_rank(&a,&one,"a.example.org","winner",T16_RX,now+T16_MAX_AGE+9));
    t16_client(&a,&one,now+8,T16_PASS);
    assert(!t16_next(&a,now+10));
    assert(t16_next(&a,now+T16_REFRESH+10)==r);
    /* Continued use must not resurrect a months-old problem. */
    t16_client(&a,&one,now+T16_REFRESH+20,T16_SEEN);
    assert(!t16_next(&a,now+T16_MAX_AGE+15));
}

static void disagreement(void) {
    init();
    t16_client(&a,&one,now,T16_STALL);
    t16_client(&a,&three,now,T16_SEEN);
    d2k_vol_result v={.rx_cut=1};
    t16_measure_resource(&a,&one,&v,now+1,"/image.png",0);
    v=(d2k_vol_result){.verdict=D2K_VOL_PASSED,.rx_direct_complete=1};
    t16_measure_resource(&a,&one,&v,now+2,"/other.jpg",0);
    assert(!t16_next(&a,now+3)); /* different path */
    v=(d2k_vol_result){.rx_cut=1};
    t16_measure_resource(&a,&one,&v,now+4,"/other.jpg",0);
    const t16_row *r=t16_next(&a,now+5);
    assert(r==t16_find(&a,&three));
    const t16_row *source=t16_alternate(&a,r,now+5);
    assert(source && !strcmp(source->resource,"/other.jpg"));
    v=(d2k_vol_result){.rx_direct_complete=1,.tcp_pair=D2K_PAIR_SILENT};
    t16_measure_resource(&a,&three,&v,now+6,"/other.jpg",0);
    assert(r->rx_pass && r->pair_silent && !r->rx_cut && r->retry<now+T16_REFRESH);
    v.tcp_pair=D2K_PAIR_PASS;
    t16_measure_resource(&a,&three,&v,now+7,"/secret?expires=123",1);
    assert(!r->resource[0] && !r->mixed && r->pair_pass);
    assert(!strstr(r->resource,"secret"));
}

static void restart(void) {
    char dir[]="/tmp/d2k-t16-XXXXXX", path[160];
    init();
    assert(mkdtemp(dir));
    snprintf(path,sizeof path,"%s/state",dir);
    t16_client(&a,&one,now,T16_STALL);
    t16_client(&a,&six,now,T16_STALL);
    t16_measure(&a,&one,&(d2k_vol_result){.rx_cut=1},now+1);
    t16_confirm(&a,&one,"verified-id",T16_RX,now+2);
    t16_measure(&a,&six,&(d2k_vol_result){0},now+3);
    assert(!t16_save(&a,path));
    struct stat st;
    assert(!stat(path,&st) && !(st.st_mode&077));
    t16_lines(&b,101,601);
    assert(t16_load(&b,path,now+4)==2 && !t16_next(&b,now+4));
    assert(t16_rank(&b,&two,"a.example.org","verified-id",T16_RX,now+4)==1);
    assert(t16_find(&b,&six)->retry==t16_find(&a,&six)->retry);
    assert(!t16_next(&b,now-100));
    memset(&b,0,sizeof b);
    assert(t16_load(&b,path,now+T16_MAX_AGE+10)==0 && !b.count);
    FILE *f=fopen(path,"r+b");
    assert(f && !fseek(f,13,SEEK_SET) && fputc('!',f)!=EOF && !fclose(f));
    assert(t16_load(&b,path,now+4)<0 && b.count==0);
    assert(!truncate(path,12));
    assert(t16_load(&b,path,now+4)<0 && b.count==0);
    unlink(path);
    rmdir(dir);
}

static void routes(void) {
    t16_route r4={0},r6={0};
    t16_route_read(&r4,4,"Iface Destination Gateway Flags RefCnt Use Metric Mask");
    t16_route_read(&r4,4,"lan0 0001A8C0 00000000 0001 0 0 0 00FFFFFF");
    t16_route_read(&r4,4,"wan0 00000000 00000000 0201 0 0 1 00000000");
    assert(!t16_route_id(&r4,4));
    t16_route_read(&r4,4,"ppp0 00000000 00000000 0001 0 0 1000 00000000");
    uint64_t id=t16_route_id(&r4,4);
    assert(id && !strcmp(r4.iface,"ppp0"));
    t16_route_read(&r4,4,"wan0 00000000 01234567 0003 0 0 2000 00000000");
    assert(t16_route_id(&r4,4)==id);
    t16_route_read(&r4,4,"wan0 00000000 01234567 0003 0 0 1000 00000000");
    assert(!t16_route_id(&r4,4)); /* ambiguous defaults */
    t16_route_read(&r4,4,"wan0 00000000 01234567 0003 0 0 10 00000000");
    assert(t16_route_id(&r4,4) && t16_route_id(&r4,4)!=id);
    const char *route6="00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
        "fe800000000000000000000000000001 000003e8 00000001 00000000 00000003 ppp0";
    t16_route_read(&r6,6,route6);
    t16_route_read(&r6,6,route6);
    assert(t16_route_id(&r6,6) && t16_route_id(&r6,6)!=id && !strcmp(r6.iface,"ppp0"));
    t16_route_read(&r6,6,"00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
        "00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo");
    assert(t16_route_id(&r6,6));
}

#ifdef __linux__
/* The kernel can report both ends of a PPP link. Only the local address
 * belongs to the line, regardless of the order of the attributes. */
static void address_attr(struct nlmsghdr *h,unsigned type,const void *p,size_t n) {
    struct rtattr *attr=(struct rtattr *)((uint8_t *)h+NLMSG_ALIGN(h->nlmsg_len));
    attr->rta_type=type;
    attr->rta_len=RTA_LENGTH(n);
    memcpy(RTA_DATA(attr),p,n);
    h->nlmsg_len=NLMSG_ALIGN(h->nlmsg_len)+RTA_ALIGN(attr->rta_len);
}

static void addresses(void) {
    t16_source src[2]={{.index=7,.iface="ppp0",.base=101},
                       {.index=9,.iface="wan6",.base=601}};
    struct {struct nlmsghdr h;struct ifaddrmsg a;uint8_t attrs[96];} m={0};
    m.h.nlmsg_len=NLMSG_LENGTH(sizeof m.a);
    m.a.ifa_family=AF_INET;
    m.a.ifa_index=8;
    const uint8_t local[]={192,0,2,10}, peer[]={192,0,2,1};
    address_attr(&m.h,IFA_LOCAL,local,4);
    address_attr(&m.h,IFA_ADDRESS,peer,4);
    assert(t16_address(src,&m.h) && !src[0].id);
    m.a.ifa_index=7;
    address_attr(&m.h,IFA_LABEL,"ppp0:1",7);
    assert(t16_address(src,&m.h) && !src[0].id);
    m.h.nlmsg_len=NLMSG_LENGTH(sizeof m.a);
    address_attr(&m.h,IFA_ADDRESS,peer,4);
    address_attr(&m.h,IFA_LOCAL,local,4);
    address_attr(&m.h,IFA_LABEL,"ppp0",5);
    assert(t16_address(src,&m.h) && src[0].id==t16_mix(101,local,4) && !src[1].id);
    m.a.ifa_family=AF_INET6;
    m.a.ifa_index=9;
    const uint8_t ips[][16]={{0xfe,0x80,0,1},{0x20,1,0xd,0xb8,1},{0x20,1,0xd,0xb8,2}};
    for(unsigned i=0;i<4;i++) {
        m.h.nlmsg_len=NLMSG_LENGTH(sizeof m.a);
        address_attr(&m.h,IFA_ADDRESS,ips[i%3],16);
        assert(t16_address(src,&m.h));
        if(i<2)assert(src[1].id==t16_mix(601,ips[i],16));
    }
    uint64_t x=t16_mix(601,ips[1],16),y=t16_mix(601,ips[2],16);
    assert(src[1].id==(x<y?x:y) && src[0].id==t16_mix(101,local,4));
    m.h.nlmsg_len--;
    assert(!t16_address(src,&m.h));
}
#endif

int main(void) {
    routes();
#ifdef __linux__
    addresses();
#endif
    isolation();
    independent();
    outcomes();
    disagreement();
    restart();
    printf("tcp16: keys, two independent points, direct pass, expiry, retry and restart OK (%zu B)\n",sizeof a);
    return 0;
}
