/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_TCP16_PROGRAM_H
#define D2K_TCP16_PROGRAM_H
#include "d2k_arm.h"
#include "d2k_compose.h"
#include "d2k_link.h"
#include "d2k_plantlv.h"
#include "tcp16_store.h"

/* No name-relative split or input tls-sni requirement. The network selector
 * already requires an actual, complete ClientHello of the measured form.
 * Keep the original ClientHello and server name, including absent SNI. */
typedef struct {
    uint8_t bytes[4096],id[16];
    size_t length;
} n16_program;

static inline int n16_program_make(n16_program *out,const char *name,unsigned shape,
                                   size_t send_cap) {
    uint8_t hello[D2K_ARM_DECOY_MAX];
    static const char hex[]="0123456789abcdef";
    size_t len=0;
    unsigned segment=d2k_arm_segment(send_cap);
    if(!out || !name || !segment ||
       (shape!=D2K_PLAN_SHAPE_MODERN && shape!=D2K_PLAN_SHAPE_LEGACY &&
        shape!=D2K_PLAN_SHAPE_ECH_TCP) ||
       d2k_white_decoy_hello(name,hello,sizeof hello,&len) ||
       !len || len+32>segment || (send_cap && len+132>send_cap))return 0;
    char txt[2*D2K_ARM_DECOY_MAX+512],err[128];
    int n=snprintf(txt,sizeof txt,"d2k-plan 1 12\nid 00000000000000000000000000000000\n"
                   "proto tcp tls\nwire detect-tcp-v1\nsegment %u\npayload 1 ",segment);
    if(n<0 || (size_t)n+2*len>=sizeof txt)return 0;
    size_t pos=(size_t)n;
    for(size_t i=0;i<len;i++) {
        txt[pos++]=hex[hello[i]>>4];
        txt[pos++]=hex[hello[i]&15];
    }
    n=snprintf(txt+pos,sizeof txt-pos,
       "\npoison 1 md5\nfake payload=1 poison=1 repeats=8 gap_us=0 place=before%s\norder forward\n",
       shape==D2K_PLAN_SHAPE_LEGACY?"":" tlsmod=rnd,dupsid");
    if(n<0 || (size_t)n>=sizeof txt-pos)return 0;
    memset(out,0,sizeof *out);
    snprintf((char *)out->id,sizeof out->id,"net16-%08x",(unsigned)t16_checksum(txt,strlen(txt)));
    char *field=strstr(txt,"\nid ")+4;
    for(unsigned i=0;i<16;i++) {
        field[2*i]=hex[out->id[i]>>4];
        field[2*i+1]=hex[out->id[i]&15];
    }
    if(d2k_plan_text_to_tlv(txt,out->bytes,sizeof out->bytes,&out->length,err,sizeof err)) {
        fprintf(stderr,"TCP16 plan unavailable: %s\n",err);
        return 0;
    }
    return out->length!=0;
}
#endif
