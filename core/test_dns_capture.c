/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.0 AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#include "d2k_dns_capture.h"
#include <assert.h>
#include <string.h>

static void put16(uint8_t *p,unsigned value) {p[0]=(uint8_t)(value>>8);p[1]=(uint8_t)value;}
static void put32(uint8_t *p,uint32_t value) {p[0]=value>>24;p[1]=value>>16;p[2]=value>>8;p[3]=value;}

static void exercise(int v6,int tcp) {
    static const uint8_t query[]={
        0,37,1,0,0,1,0,0,0,0,0,0,
        4,'_','s','v','c',7,'E','x','a','m','p','l','e',0,0,33,0,1
    };
    uint8_t packet[128]={0},dst[16],expected[16]={0};
    expected[0]=v6?0xfd:192;expected[v6?15:3]=1;
    size_t ip=v6?40:20,header=tcp?22:8;
    size_t total=ip+header+sizeof query;
    packet[0]=v6?0x60:0x45;packet[v6?6:9]=tcp?6:17;
    put16(packet+(v6?4:2),(unsigned)(v6?total-ip:total));
    memcpy(packet+(v6?24:16),expected,v6?16:4);put16(packet+ip+2,53);
    if(tcp) {packet[ip+12]=0x50;packet[ip+13]=0x18;put16(packet+ip+20,sizeof query);}
    else put16(packet+ip+4,(unsigned)(header+sizeof query));
    memcpy(packet+ip+header,query,sizeof query);
    char name[256];uint16_t type;int family;
    assert(d2k_dns_capture_question(packet,total,dst,&family,name,&type));
    assert(!strcmp(name,"_svc.Example")&&type==33&&family==(v6?6:4));
    assert(!memcmp(dst,expected,sizeof dst));
    assert(!d2k_dns_capture_question(packet,total-1,dst,&family,name,&type));
    packet[ip+header+2]=0x81;assert(!d2k_dns_capture_question(packet,total,dst,&family,name,&type));
    packet[ip+header+2]=1;put16(packet+ip+2,5353);
    assert(!d2k_dns_capture_question(packet,total,dst,&family,name,&type));
}

static size_t label(uint8_t *p,const char *part,size_t n) {p[0]=n;memcpy(p+1,part,n);return n+1;}
static size_t dns_response(uint8_t *p,int v6,int tcp,uint16_t qtype,int cname,int second,uint32_t ttl) {
    uint8_t dns[512]={0};size_t n=12;
    dns[2]=0x81;dns[3]=0x80;put16(dns+4,1);put16(dns+6,(cname?1:0)+1+(second!=0));
    n+=label(dns+n,"video",5);n+=label(dns+n,"example",7);dns[n++]=0;
    put16(dns+n,qtype);put16(dns+n+2,1);n+=4;
    size_t owner=12;
    if(cname) {
        dns[n++]=0xc0;dns[n++]=0x0c;put16(dns+n,5);put16(dns+n+2,1);put32(dns+n+4,ttl);n+=8;
        size_t rd=n;n+=2;owner=n;n+=label(dns+n,"media",5);n+=label(dns+n,"example",7);dns[n++]=0;
        put16(dns+rd,(uint16_t)(n-rd-2));
    }
    for(int i=0;i<1+(second!=0);i++) {
        dns[n++]=0xc0;dns[n++]=(uint8_t)owner;put16(dns+n,qtype);put16(dns+n+2,1);put32(dns+n+4,ttl);n+=8;
        size_t bytes=qtype==1?4:16;put16(dns+n,(uint16_t)bytes);n+=2;
        if(qtype==1) {dns[n]=192;dns[n+1]=0;dns[n+2]=2;dns[n+3]=8+i;}
        else {dns[n]=0x20;dns[n+1]=1;dns[n+2]=0xd;dns[n+3]=0xb8;dns[n+15]=8+i;}
        n+=bytes;
    }
    size_t ip=v6?40:20,header=tcp?22:8,total=ip+header+n;
    memset(p,0,total);p[0]=v6?0x60:0x45;p[v6?6:9]=tcp?6:17;
    put16(p+(v6?4:2),(unsigned)(v6?total-ip:total));
    const uint8_t resolver4[]={192,168,1,1},client4[]={198,51,100,7};
    if(v6) {p[8]=0xfd;p[8+15]=1;p[24]=0xfd;p[24+15]=2;}
    else {memcpy(p+12,resolver4,4);memcpy(p+16,client4,4);}
    put16(p+ip,53);put16(p+ip+2,41000);
    if(tcp) {p[ip+12]=0x50;p[ip+13]=0x18;put16(p+ip+20,(unsigned)n);memcpy(p+ip+22,dns,n);}
    else {put16(p+ip+4,(unsigned)(8+n));memcpy(p+ip+8,dns,n);}
    return total;
}

static void exercise_answer(int v6,int tcp) {
    uint8_t packet[1024];d2k_dns_answer answer;
    size_t total=dns_response(packet,v6,tcp,v6?28:1,1,1,30);
    int rc=d2k_dns_capture_answer(packet,total,&answer);
    assert(rc);
    assert(answer.family==(v6?6:4) && answer.count==2 && answer.ttl==30 && answer.type==(v6?28:1));
    assert(!strcmp(answer.name,"media.example"));
    assert(!strcmp(answer.question,"video.example"));
    if(v6) {assert(answer.server[0]==0xfd && answer.server[15]==1);assert(answer.client[0]==0xfd&&answer.client[15]==2);assert(answer.addresses[1][15]==9);}
    else {assert(!memcmp(answer.client,"\xc6\x33\x64\x07",4));assert(answer.addresses[0][3]==8&&answer.addresses[1][3]==9);}
    assert(!d2k_dns_capture_answer(packet,total-1,&answer));
    size_t dns=(v6?40:20)+(tcp?22:8);
    packet[dns+2]|=2; /* partial RRsets do not replace a learned set */
    assert(!d2k_dns_capture_answer(packet,total,&answer));
    packet[dns+2]&=~2;
    size_t last=total-(v6?28:16);
    put32(packet+last+6,2);
    assert(d2k_dns_capture_answer(packet,total,&answer) && answer.ttl==2 && answer.cname_ttl==30);
    put32(packet+last+6,30);
    packet[last+1]=18; /* unrelated RR owned by example */
    assert(d2k_dns_capture_answer(packet,total,&answer) && answer.count==1);
    put32(packet+dns+31+6,3);
    assert(d2k_dns_capture_answer(packet,total,&answer) && answer.ttl==3 && answer.cname_ttl==3);
    packet[(v6?40:20)+(tcp?24:10)]=0; /* QR=0 is not an answer. */
    assert(!d2k_dns_capture_answer(packet,total,&answer));
}

#include "include/d2k_dns_syn.h"
static const char *dns_syn_packet(struct dns_syn_table *t,const uint8_t *p,
                                  size_t n,int reply,int64_t now) {
    return dns_syn_packet_from(t,p,n,reply,now,NULL);
}
/* First the original name and its CNAME, then the OS refreshes the A
 * record by its terminal owner. Both refer to the very same LAN answer. */
static void exercise_terminal_query(void) {
    enum { ROOT_FIRST, OWNER_FIRST, TWO_NAMES, OWNER_MOVED, EXPIRED, OTHER_CLIENT,
           WITHDRAWN, OWNER_EXPIRED, LONG_PAIR, SHORT_ADDRESS, SHORT_CNAME, CHAT_OWNER };
    for(int mode=ROOT_FIRST;mode<=CHAT_OWNER;mode++) {
        struct dns_syn_table t={0};
        d2k_dns_answer a={.family=4,.type=1,.ttl=49,.count=1,.client={192,168,1,9},
            .addresses={{192,0,2,56}},.question="www.example.org",.name="edge.example.org"};
        if(mode==LONG_PAIR) {
            for(int i=0;i<4;i++) {
                memset(a.question+61*i,'p',60);
                a.question[61*i+60]='.';
            }
            strcpy(a.question+244,"org");
        }
        if(mode==CHAT_OWNER)strcpy(a.name,"chat.cdn.whatsapp.net");
        d2k_dns_answer owner=a;
        strcpy(owner.question,mode==CHAT_OWNER?a.name:"EDGE.example.org");
        owner.ttl=29;
        uint8_t p[40]={0x45,0,0,40,0,0,0,0,64,6};
        memcpy(p+12,a.client,4);memcpy(p+16,a.addresses[0],4);
        put16(p+20,50123);put16(p+22,443);put32(p+24,91);p[32]=0x50;p[33]=2;
        if(mode==OTHER_CLIENT)a.client[3]++;
        if(mode==EXPIRED)a.ttl=1;
        if(mode==SHORT_ADDRESS || mode==SHORT_CNAME){
            a.ttl=2;a.cname_ttl=mode==SHORT_ADDRESS?3542:2;
        }
        if(mode==OWNER_FIRST)dns_syn_answer(&t,&owner,990);
        dns_syn_answer(&t,&a,1000);
        if(mode==OWNER_MOVED)owner.addresses[0][3]++;
        if(mode==WITHDRAWN)owner.ttl=0;
        if(mode==OWNER_EXPIRED)owner.ttl=1;
        if(mode!=OWNER_FIRST)dns_syn_answer(&t,&owner,1010);
        if(mode==TWO_NAMES) {
            strcpy(a.question,"api.example.org");
            dns_syn_answer(&t,&a,1020);
        }
        assert(!dns_syn_packet(&t,p,40,0,1100));
        assert(!dns_syn_packet(&t,p,40,0,2100));
        const char *name=dns_syn_packet(&t,p,40,0,3100);
        if(mode==ROOT_FIRST || mode==OWNER_FIRST || mode==SHORT_ADDRESS) {
            assert(name && !strcmp(name,"www.example.org"));
            const char *names[4];
            assert(dns_syn_names(&t,p,3100,names)==1 && !strcmp(names[0],name));
            if(mode==ROOT_FIRST || mode==SHORT_ADDRESS)assert(!dns_syn_names(&t,p,30010,names));
            assert(!dns_syn_names(&t,p,51000,names));
        } else if(mode==OTHER_CLIENT)assert(name && !strcmp(name,owner.question));
        else assert(!name);
    }
}
static void exercise_timeout(void) {
    struct dns_syn_table t={0};
    d2k_dns_answer a={.family=4,.type=1,.ttl=30,.count=1,.client={192,168,1,90},
        .addresses={{66,254,114,41}},.question="www.example.com"};
    uint8_t p[40]={0x45,0,0,40,0,0,0,0,64,6};
    memcpy(p+12,a.client,4);memcpy(p+16,a.addresses[0],4);
    put16(p+20,50123);put16(p+22,443);put32(p+24,91);p[32]=0x50;p[33]=2;
    /* One successful TCP connection must not hide a different unanswered
       opening to the same IPv4, including reuse of the client port. */
    for(int reuse=0;reuse<2;reuse++) {
        memset(&t,0,sizeof t);
        dns_syn_answer(&t,&a,1000);
        uint8_t q[40],r[40];memcpy(q,p,40);memcpy(r,p,40);
        memcpy(r+12,p+16,4);memcpy(r+16,p+12,4);
        put16(r+20,443);put16(r+22,50123);r[33]=0x12;put32(r+28,92);
        assert(!dns_syn_packet(&t,p,40,0,1010));
        assert(!dns_syn_packet(&t,r,40,1,1100));
        if(!reuse)put16(q+20,50124);
        put32(q+24,12345);
        assert(!dns_syn_packet(&t,q,40,0,2000));
        assert(!dns_syn_packet(&t,q,40,0,3000));
        assert(!dns_syn_packet(&t,r,40,1,3100));
        assert(dns_syn_packet(&t,q,40,0,4000));
        assert(!dns_syn_packet(&t,q,40,0,5000));
    }
    for(int mode=0;mode<12;mode++) {
        memset(&t,0,sizeof t);
        dns_syn_answer(&t,&a,1000);
        uint8_t q[40];memcpy(q,p,40);
        if(mode==1)q[15]++;
        if(mode==2){d2k_dns_answer other=a;strcpy(other.question,"another.example.com");dns_syn_answer(&t,&other,1001);}
        if(mode==3)q[33]=0x12;
        if(mode==4)q[23]++;
        assert(!dns_syn_packet(&t,q,40,0,1010));
        assert(!dns_syn_packet(&t,q,40,0,2010));
        if(mode==5){
            uint8_t r[40];memcpy(r,p,40);memcpy(r+12,p+16,4);memcpy(r+16,p+12,4);
            put16(r+20,443);put16(r+22,50123);r[33]=0x12;put32(r+28,92);
            assert(!dns_syn_packet(&t,r,40,1,2100));
        }
        if(mode==6)q[27]++;
        if(mode==8)q[21]++;
        if(mode==9){d2k_dns_answer newer=a;newer.addresses[0][3]++;dns_syn_answer(&t,&newer,2100);}
        if(mode==10){d2k_dns_answer expired=a;expired.ttl=0;dns_syn_answer(&t,&expired,2100);}
        if(mode==11)q[6]=32;
        const char *hit=dns_syn_packet(&t,q,40,0,mode==7?31000:4010);
        if(mode)assert(!hit);
        else assert(hit && !strcmp(hit,a.question));
        assert(!dns_syn_packet(&t,q,40,0,mode==7?32000:5000));
    }
}
static void exercise_whatsapp_shared(void) {
    struct dns_syn_table t={0};
    d2k_dns_answer a={.family=4,.type=1,.ttl=30,.count=1,.client={192,168,1,90},
        .addresses={{157,240,224,60}},.question="web.whatsapp.com"};
    uint8_t p[40]={0x45,0,0,40,0,0,0,0,64,6};
    memcpy(p+12,a.client,4);memcpy(p+16,a.addresses[0],4);
    put16(p+20,50123);put16(p+22,443);put32(p+24,91);p[32]=0x50;p[33]=2;
    dns_syn_answer(&t,&a,1000);
    strcpy(a.question,"graph.whatsapp.net"); dns_syn_answer(&t,&a,1001);
    strcpy(a.question,"mmg.whatsapp.net"); dns_syn_answer(&t,&a,1002);
    assert(!dns_syn_packet(&t,p,40,0,1010));
    assert(!dns_syn_packet(&t,p,40,0,2010));
    assert(dns_syn_packet(&t,p,40,0,4010));
    const char *names[4];
    assert(dns_syn_names(&t,p,4010,names)==3);
    assert(!strcmp(names[0],"web.whatsapp.com") && !strcmp(names[1],"graph.whatsapp.net")
           && !strcmp(names[2],"mmg.whatsapp.net"));
    a.ttl=0; dns_syn_answer(&t,&a,4011);
    assert(dns_syn_names(&t,p,4011,names)==2);
    a.ttl=30; strcpy(a.question,"notwhatsapp.net"); dns_syn_answer(&t,&a,4012);
    assert(!dns_syn_names(&t,p,4012,names));
    assert(!dns_syn_names(&t,p,40000,names));
}

/* The resolver transport and the address family used by the app are
 * independent. Only the host that received this A may report its timeout. */
static void exercise_a_over_ipv6(void) {
    const uint8_t mac[6]={2,1},other[6]={2,2};
    enum { ORDINARY, OTHER_CLIENT, NO_QUESTION, ALIAS, WITHDRAW, REPLACE,
           ANSWER, MOVED, NO_MAC, NEW_SEQ, EXPIRED, RESTORE, RETURN_IP,
           NATIVE_AFTER_WITHDRAW, REFRESH, RESET };
    for(int mode=ORDINARY;mode<=RESET;mode++) {
        struct dns_syn_table t={0};
        d2k_dns_answer a={.family=6,.type=1,.ttl=9,.count=1,.client={0xfd,1},
            .addresses={{192,0,2,37}},.question="assets.example"};
        uint8_t p[40]={0x45,0,0,40,0,0,0,0,64,6};
        memcpy(p+12,(uint8_t[]){192,168,1,90},4);
        memcpy(p+16,a.addresses[0],4);
        put16(p+20,50123);put16(p+22,443);put32(p+24,91);p[32]=0x50;p[33]=2;
        if(mode!=NO_QUESTION)dns_client_seen(&t,6,a.client,mac,100);
        dns_syn_answer(&t,&a,200);
        dns_retry_answer(&t,&a,200);
        if(mode==ALIAS) {
            strcpy(a.question,"other.example");
            dns_retry_answer(&t,&a,300);
        }
        const uint8_t *src=mode==OTHER_CLIENT ? other:mac;
        assert(!dns_syn_packet_from(&t,p,40,0,1000,src));
        assert(!dns_syn_packet_from(&t,p,40,0,2000,src));
        if(mode==WITHDRAW || mode==REPLACE || mode==RESTORE ||
           mode==RETURN_IP || mode==NATIVE_AFTER_WITHDRAW) {
            d2k_dns_answer changed=a;
            if(mode==REPLACE || mode==RETURN_IP)changed.addresses[0][3]++;
            else changed.ttl=0;
            dns_retry_answer(&t,&changed,2100);
        }
        if(mode==RESTORE || mode==RETURN_IP || mode==REFRESH)
            dns_retry_answer(&t,&a,2200);
        if(mode==NATIVE_AFTER_WITHDRAW) {
            a.family=4;memcpy(a.client,p+12,4);
            dns_client_seen(&t,4,a.client,mac,2150);
            dns_syn_answer(&t,&a,2200);
            dns_retry_answer(&t,&a,2200);
        }
        if(mode==ANSWER || mode==RESET) {
            uint8_t r[40];memcpy(r,p,40);
            memcpy(r+12,p+16,4);memcpy(r+16,p+12,4);
            put16(r+20,443);put16(r+22,50123);r[33]=mode==RESET?0x14:0x12;put32(r+28,92);
            assert(!dns_syn_packet_from(&t,r,40,1,2200,NULL));
        }
        if(mode==MOVED)src=other;
        if(mode==NO_MAC)src=NULL;
        if(mode==NEW_SEQ)put32(p+24,120);
        int64_t now=mode==EXPIRED?9200:3100;
        const char *name=dns_syn_packet_from(&t,p,40,0,now,src);
        if(mode==RESTORE || mode==RETURN_IP || mode==NATIVE_AFTER_WITHDRAW) {
            /* The earlier two attempts must not count after withdrawal. */
            assert(!name);
            assert(!dns_syn_packet_from(&t,p,40,0,now+1000,src));
            assert(dns_syn_packet_from(&t,p,40,0,now+2000,src));
        }
        else if(mode!=ORDINARY && mode!=REFRESH)assert(!name);
        else {
            assert(name && !strcmp(name,"assets.example"));
            const char *names[4];
            assert(dns_syn_names(&t,p,now,names)==1 && !strcmp(names[0],name));
            assert(!dns_syn_packet_from(&t,p,40,0,now+1000,src));
        }
    }
}
static void stalled(void *ctx,const char *name,const char *addr,uint16_t port) {
    assert((!strcmp(name,"g.whatsapp.net") || !strcmp(name,"chat.cdn.whatsapp.net")) && !strcmp(addr,"2a03:2880::1") && port==5222);
    ++*(int *)ctx;
}
static void test_chat(void){
    struct dns_syn_table t={0};
    int hits=0;
    uint8_t mac[6]={1},other[6]={2},p[105]={0x60};
    d2k_dns_answer a={.family=4,.question="g.whatsapp.net",.type=28,.count=1,.ttl=60};
    assert(inet_pton(AF_INET6,"2a03:2880::1",a.addresses[0])==1);
    dns_client_seen(&t,4,a.client,mac,0);
    dns_retry_answer(&t,&a,1);
    memcpy(p+24,a.addresses[0],16);p[6]=6;p[5]=65;
    put16(p+42,5222);p[52]=0x50;p[53]=0x18;
    for(int i=0;i<3;i++)dns_retry_packet(&t,p,sizeof p,other,1000*i+5,stalled,&hits);
    for(int i=0;i<3;i++){
        p[47]=i; dns_retry_packet(&t,p,sizeof p,mac,1000*i+3000,stalled,&hits);
    }
    dns_retry_packet(&t,p,sizeof p,mac,6000,stalled,&hits);
    assert(!hits);
    dns_retry_packet(&t,p,sizeof p,mac,7000,stalled,&hits);
    assert(hits==1);
    strcpy(a.question,"chat.cdn.whatsapp.net");
    dns_client_seen(&t,4,a.client,mac,27000);
    dns_retry_answer(&t,&a,27001);
    for(int i=0;i<3;i++)dns_retry_packet(&t,p,sizeof p,mac,28000+1000*i,stalled,&hits);
    assert(hits==3);
}
static void save_timeout(void *ctx,const d2k_syn_attempt *a) {
    d2k_syn_attempt *out=ctx;
    assert(!out->sport);
    *out=*a;
}

static void exercise_open_retry(void) {
    d2k_dns_answer a={.family=4,.type=1,.ttl=30,.count=1,.client={192,168,1,67},
        .addresses={{34,50,152,96}},.question="voice.example"};
    for(int mode=0;mode<6;mode++) {
        d2k_syn_attempt hit={0};
        struct dns_syn_table t={.on_timeout=save_timeout,.timeout_ctx=&hit};
        dns_syn_answer(&t,&a,1000);
        uint8_t p[64]={0x45,0,0,64,0,0,0,0,64,6};
        memcpy(p+12,a.client,4);memcpy(p+16,a.addresses[0],4);
        put16(p+20,50720);put16(p+22,443);put32(p+24,3527852661u);p[32]=0xb0;p[33]=2;
        dns_syn_packet(&t,p,sizeof p,0,1010);
        dns_syn_packet(&t,p,sizeof p,0,2010);
        assert(!hit.sport);
        if(mode==1)put16(p+20,50782);
        if(mode==2)put32(p+24,99);
        if(mode==3){
            uint8_t r[40]={0x45,0,0,40,0,0,0,0,64,6};
            memcpy(r+12,p+16,4);memcpy(r+16,p+12,4);
            put16(r+20,443);put16(r+22,50720);put32(r+28,3527852662u);
            r[32]=0x50;r[33]=0x12;
            dns_syn_packet(&t,r,sizeof r,1,2050);
        }
        if(mode==4)p[32]=0x50; /* SYN with payload */
        if(mode==5){strcpy(a.question,"other.example");dns_syn_answer(&t,&a,2100);}
        dns_syn_packet(&t,p,sizeof p,0,4010);
        dns_syn_packet(&t,p,sizeof p,0,5010);
        if(mode)assert(!hit.sport);
        else {
            assert(hit.sport==50720 && hit.seq==3527852661u);
            assert(!memcmp(hit.client,a.client,4) && !memcmp(hit.server,a.addresses[0],4));
            assert(hit.expires_ms>4010 && hit.expires_ms<=31000);
        }
    }
}

#include "syn_retry.h"
static void exercise_retry_guard(void) {
    const char *line="ipv4 2 tcp 6 114 SYN_SENT src=192.168.1.67 dst=34.50.152.96 sport=50720 dport=443 packets=3 bytes=180 [UNREPLIED] src=34.50.152.96 dst=192.0.2.1 sport=443 dport=50721 packets=0 bytes=0 ";
    d2k_syn_attempt a={.client={192,168,1,67},.server={34,50,152,96},.sport=50720};
    ct_proc_row r;
    assert(retry_unanswered(line,&a,&r));
    a.sport++;
    assert(!retry_unanswered(line,&a,&r));
    a.sport--;
    char buf[256];
    strcpy(buf,line);
    strstr(buf,"packets=3")[8]='2';
    assert(!retry_unanswered(buf,&a,&r));
    strcpy(buf,line);
    strstr(buf,"packets=0")[8]='1';
    assert(!retry_unanswered(buf,&a,&r));
    strcpy(buf,line);
    strstr(buf,"SYN_SENT")[0]='X';
    assert(!retry_unanswered(buf,&a,&r));
    assert(retry_unanswered(line,&a,&r));
    struct sockaddr_in local={.sin_port=htons(50721)};
    memcpy(&local.sin_addr,r.side[1].dst,4);
    assert(!retry_other_port(&r,&local));
    local.sin_port=htons(50782);
    assert(retry_other_port(&r,&local));
    local.sin_addr.s_addr=0;
    assert(!retry_other_port(&r,&local));
}

int main(void) {
    assert(d2k_dns_capture_wake_fd(NULL)==-1);
    exercise_a_over_ipv6();
    exercise_retry_guard();
    exercise_open_retry();
    test_chat();
    exercise_whatsapp_shared();
    exercise_terminal_query();
    exercise_timeout();
    for(int v6=0;v6<2;v6++)for(int tcp=0;tcp<2;tcp++) {exercise(v6,tcp);exercise_answer(v6,tcp);}
    return 0;
}
