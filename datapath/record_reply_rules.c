/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include "d2k_lwrules.h"
#include "d2k_record_reply_rules.h"

#define CHAIN "D2K_RSH_PRE"

static int run(const char *tool, const char *op, const char *chain) {
    char *args[] = {(char *)tool,"-w","-t","raw",(char *)op,(char *)chain,NULL};
    return d2k_lwrules_spawn(NULL,args);
}

static int jump(const char *tool, const char *op) {
    char *args[] = {(char *)tool,"-w","-t","raw",(char *)op,"PREROUTING",
                    "-j",CHAIN,NULL};
    return d2k_lwrules_spawn(NULL,args);
}

int d2k_record_reply_rules_open(void) {
    const char *tools[] = {"iptables","ip6tables"};
    for (size_t i=0; i<2; ++i) {
        (void)run(tools[i],"-N",CHAIN);
        if (run(tools[i],"-F",CHAIN)) return -1;
        if (jump(tools[i],"-C") && jump(tools[i],"-I")) return -1;
    }
    return 0;
}

static int rule(const d2k_ct_tuple *reply, uint16_t queue, const char *op) {
    if (!reply || reply->proto!=6 || (reply->family!=4 && reply->family!=6)) return -1;
    char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN], sport[8], dport[8], q[8];
    int af=reply->family==4?AF_INET:AF_INET6;
    if (!inet_ntop(af,reply->src,src,sizeof src) ||
        !inet_ntop(af,reply->dst,dst,sizeof dst)) return -1;
    snprintf(sport,sizeof sport,"%u",(unsigned)reply->sport_be[0]<<8|reply->sport_be[1]);
    snprintf(dport,sizeof dport,"%u",(unsigned)reply->dport_be[0]<<8|reply->dport_be[1]);
    snprintf(q,sizeof q,"%u",queue);
    char *args[] = {reply->family==4?"iptables":"ip6tables","-w","-t","raw",
                    (char *)op,CHAIN,"-p","tcp","-s",src,"-d",dst,
                    "--sport",sport,"--dport",dport,"--tcp-flags","SYN,ACK","ACK",
                    "-j","NFQUEUE","--queue-num",q,NULL};
    return d2k_lwrules_spawn(NULL,args);
}

int d2k_record_reply_rules_add(const d2k_ct_tuple *reply, uint16_t queue) {
    if (rule(reply,queue,"-C")==0) return 0;
    return rule(reply,queue,"-A")==0 ? 0 : -1;
}

int d2k_record_reply_rules_remove(const d2k_ct_tuple *reply, uint16_t queue) {
    int rc=rule(reply,queue,"-C");
    return rc==0 ? rule(reply,queue,"-D") : rc==1 ? 0 : -1;
}

void d2k_record_reply_rules_close(void) {
    const char *tools[] = {"iptables","ip6tables"};
    for (size_t i=0; i<2; ++i) {
        (void)run(tools[i],"-F",CHAIN);
        for (unsigned attempt=0; attempt<16 && jump(tools[i],"-C")==0; ++attempt)
            if (jump(tools[i],"-D")) break;
        (void)run(tools[i],"-X",CHAIN);
    }
}
