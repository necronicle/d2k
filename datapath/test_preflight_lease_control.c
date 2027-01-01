/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.0 AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include "d2k_ctlsrv.h"
#include "d2k_ctl.h"
#include "d2k_preflight_lease.h"

static const uint8_t tiny[]={'D','2','K','P',0,1,0,18,0,0,0,3,0,2,0,2,6,1,1,0x14,0,11,0,7,3,9,1,0,0,9,96,0,1,0,0x10,0,5,0,1,0x16,3,1};
#define FAIL() do{fprintf(stderr,"%s:%d FAIL\n",__func__,__LINE__);return 1;}while(0)
int main(void) {
    d2k_ctlsrv cx={0};cx.sess=d2k_session_new(8,0);
    if(!cx.sess||d2k_session_set_preflight(cx.sess,1))return 2;
    d2k_pf_scope scope={0};scope.family=4;scope.shape=D2K_PLAN_SHAPE_MODERN;
    scope.server_port=htons(443);scope.path=7;scope.client[0]=192;scope.client[1]=168;scope.client[3]=9;
    scope.server[0]=192;scope.server[2]=2;scope.server[3]=8;strcpy(scope.name,"video.example");
    uint8_t command[1024]={0};size_t n=0;
    command[n++]=4;memcpy(command+n,scope.client,16);n+=16;memcpy(command+n,scope.server,16);n+=16;
    command[n++]=scope.shape;command[n++]=0;command[n++]=0;command[n++]=0;command[n++]=7;
    uint16_t port=htons(443);memcpy(command+n,&port,2);n+=2;
    command[n++]=0;command[n++]=0;command[n++]=1;command[n++]=0; /* 256 ms */
    size_t name_len=strlen(scope.name);command[n++]=0;command[n++]=(uint8_t)name_len;
    memcpy(command+n,scope.name,name_len);n+=name_len;
    uint8_t id[16]={9};memcpy(command+n,id,16);n+=16;memcpy(command+n,tiny,sizeof tiny);n+=sizeof tiny;
    d2k_ctlsrv_command(&cx,D2K_CMD_SET_PREFLIGHT_LEASE,command,n);
    const d2k_plan *installed=d2k_session_find_preflight_lease(cx.sess,&scope,100);
    if(cx.ok_cmds!=1||!cx.installed_binding.temporary||cx.installed_binding.shape!=D2K_PLAN_SHAPE_MODERN)FAIL();
    if(!installed)FAIL();
    command[name_len+46+0]^=1; /* wrong lease ID */
    d2k_ctlsrv_command(&cx,D2K_CMD_DEL_PREFLIGHT_LEASE,command,46+name_len+16);
    if(d2k_session_find_preflight_lease(cx.sess,&scope,100)!=installed)FAIL();
    command[name_len+46]^=1;d2k_ctlsrv_command(&cx,D2K_CMD_DEL_PREFLIGHT_LEASE,command,46+name_len+16);
    if(d2k_session_find_preflight_lease(cx.sess,&scope,100))FAIL();
    d2k_ctlsrv_command(&cx,D2K_CMD_SET_PREFLIGHT_LEASE,command,n-1);
    if(!cx.bad_cmds)FAIL();
    const uint8_t tls[]={'D','2','K','P',0,1,0,1,0,0,0,2,0,2,0,2,6,1,1,3,0,1,0};
    scope.path=command[37]=0;
    scope.shape=command[33]=D2K_PLAN_SHAPE_ECH_TCP;
    n=46+name_len+16;
    memcpy(command+n,tls,sizeof tls);
    d2k_ctlsrv_command(&cx,D2K_CMD_SET_PREFLIGHT_LEASE,command,n+sizeof tls);
    if(!cx.installed_binding.temporary || cx.installed_binding.kind!=D2K_BIND_NAME ||
       !d2k_rx_trial_find(d2k_session_plans(cx.sess),&scope,123,(uint8_t[16]){1},1,100))FAIL();
    memset(command+40,0,4);
    d2k_ctlsrv_command(&cx,D2K_CMD_DEL_PREFLIGHT_LEASE,command,n);
    if(d2k_rx_trial_find(d2k_session_plans(cx.sess),&scope,123,(uint8_t[16]){1},1,101))FAIL();
    /* #86. Byte goal is specific to SET_RX_TRIAL. KEEP cannot be used on
       an unmeasured flow, with a different token or to change the expiry. */
    d2k_plantab *tab=d2k_session_plans(cx.sess);
    const uint8_t epoch[16]={1};
    command[42]=1;
    uint64_t bad=cx.bad_cmds;
    d2k_ctlsrv_command(&cx,D2K_CMD_SET_RX_TRIAL,command,n+sizeof tls);
    if(cx.bad_cmds!=bad+1)FAIL();
    command[36]=176; /* 45056 bytes */
    d2k_ctlsrv_command(&cx,D2K_CMD_SET_RX_TRIAL,command,n+sizeof tls);
    d2k_binding_context ctx=cx.installed_binding;
    const d2k_plan *measured=d2k_rx_trial_find(tab,&scope,123,epoch,1,110);
    if(!measured || !ctx.temporary || d2k_rx_trial_goal(tab,measured)!=45056)FAIL();
    command[36]=command[42]=0;
    d2k_ctlsrv_command(&cx,D2K_CMD_KEEP_RX_TRIAL,command,n);
    if(cx.bad_cmds!=bad+2 || d2k_rx_trial_find(tab,&scope,124,epoch,2,111))FAIL();
    if(!d2k_rx_trial_progress(tab,&ctx,id,epoch,1,45056,112))FAIL();
    command[46+name_len]^=1;
    d2k_ctlsrv_command(&cx,D2K_CMD_KEEP_RX_TRIAL,command,n);
    command[46+name_len]^=1;
    command[42]=1;
    d2k_ctlsrv_command(&cx,D2K_CMD_KEEP_RX_TRIAL,command,n);
    if(cx.bad_cmds!=bad+4 || d2k_rx_trial_find(tab,&scope,124,epoch,2,113))FAIL();
    command[42]=0;
    d2k_ctlsrv_command(&cx,D2K_CMD_KEEP_RX_TRIAL,command,n);
    if(d2k_rx_trial_find(tab,&scope,124,epoch,2,114)!=measured ||
       d2k_rx_trial_find(tab,&scope,125,epoch,3,256000000))FAIL();
    /* #108. Legacy leases require a byte goal and an exact shape. */
    command[33]=D2K_PLAN_SHAPE_LEGACY;
    command[42]=1;
    bad=cx.bad_cmds;
    d2k_ctlsrv_command(&cx,D2K_CMD_SET_PREFLIGHT_LEASE,command,n+sizeof tls);
    if(cx.bad_cmds!=bad+1)FAIL();
    command[36]=128;
    d2k_ctlsrv_command(&cx,D2K_CMD_SET_RX_TRIAL,command,n+sizeof tls);
    if(cx.bad_cmds!=bad+2)FAIL(); /* no Legacy length */
    command[41]=9;command[42]=39;command[43]=192; /* 600000 ms */
    command[33]=D2K_PLAN_SHAPE_MODERN;
    d2k_ctlsrv_command(&cx,D2K_CMD_SET_RX_TRIAL,command,n+sizeof tls);
    if(cx.bad_cmds!=bad+3)FAIL();
    command[33]=D2K_PLAN_SHAPE_LEGACY;
    command[n]=0;command[n+1]=226;
    memcpy(command+n+2,tls,sizeof tls);
    command[43]=193; /* 600001 ms */
    d2k_ctlsrv_command(&cx,D2K_CMD_SET_RX_TRIAL,command,n+2+sizeof tls);
    if(cx.bad_cmds!=bad+4)FAIL();
    command[43]=192;
    d2k_ctlsrv_command(&cx,D2K_CMD_SET_RX_TRIAL,command,n+2+sizeof tls);
    if(cx.bad_cmds!=bad+4 || d2k_rx_trial_find(tab,&scope,123,epoch,1,120))FAIL();
    scope.shape=D2K_PLAN_SHAPE_LEGACY;
    scope.legacy_record_len=396;
    if(d2k_rx_trial_find(tab,&scope,124,epoch,2,120))FAIL();
    scope.legacy_record_len=226;
    uint64_t login=278000000000ull;
    measured=d2k_rx_trial_find(tab,&scope,123,epoch,1,login);
    if(!measured || d2k_rx_trial_goal(tab,measured)!=32768)FAIL();
    if(!d2k_rx_trial_find(tab,&scope,123,epoch,1,login+119999999999ull) ||
        d2k_rx_trial_find(tab,&scope,123,epoch,1,login+120000000000ull))FAIL();
    d2k_session_free(cx.sess);puts("preflight lease control: all checks passed");return 0;
}
