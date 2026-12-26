/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#include <assert.h>
#include <stdlib.h>

/* Fail only allocations in the table. Loading the plan is independent. */
static int deny_node, deny_growth;
static void *node_alloc(size_t n) { return deny_node ? NULL : malloc(n); }
static void *vector_alloc(void *p,size_t n) { return deny_growth ? NULL : realloc(p,n); }
#define malloc node_alloc
#define realloc vector_alloc
#include "plans.c"
#undef realloc
#undef malloc

static d2k_plan *new_plan(void) {
    const uint8_t bytes[]={'D','2','K','P',0,1,0,1,0,0,0,1,1,3,0,1,0};
    char err[128]; d2k_plan *p=NULL;
    assert(d2k_plan_load(bytes,sizeof bytes,&p,err,sizeof err)==0);
    return p;
}

int main(void) {
    d2k_plantab *t=d2k_plantab_new(1);
    const uint8_t root[]="example.com", a[]="a.example.com", b[]="b.example.com";
    d2k_plan *original=new_plan();
    assert(t && !d2k_plantab_set_suffix_family(t,root,sizeof root-1,1,original,1,4));
    uint64_t rev=d2k_plantab_revision(t);
    deny_node=1;
    assert(d2k_plantab_set_suffix_family(t,a,sizeof a-1,2,new_plan(),1,4)==-1);
    assert(d2k_plantab_set_bypass_family(t,a,sizeof a-1,6,1,4)==-1);
    assert(d2k_plantab_suffix_count(t)==1 && d2k_plantab_bypass_count(t)==0);
    assert(d2k_plantab_revision(t)==rev);
    deny_node=0; deny_growth=1;
    assert(d2k_plantab_set_bypass_family(t,a,sizeof a-1,6,1,4)==-1);
    assert(d2k_plantab_find(t,a,sizeof a-1,0,3,1)==original);
    deny_growth=0;
    assert(!d2k_plantab_set_bypass_family(t,a,sizeof a-1,6,1,4));
    deny_growth=1;
    int rejected=0;
    for(unsigned i=0;i<300;i++) {
        char host[32]; int len=snprintf(host,sizeof host,"x%u.example.com",i);
        if(d2k_plantab_set_bypass_family(t,(uint8_t *)host,(size_t)len,6,1,4)==-1) {
            rejected=1; break;
        }
    }
    assert(rejected && !d2k_plantab_find(t,a,sizeof a-1,0,4,1));
    assert(d2k_plantab_find(t,b,sizeof b-1,0,4,1)==original);
    deny_node=1;
    d2k_plan *replacement=new_plan();
    assert(!d2k_plantab_set_suffix_family(t,root,sizeof root-1,5,replacement,1,4));
    assert(d2k_plantab_find(t,b,sizeof b-1,0,6,1)==replacement);
    assert(d2k_plantab_del_bypass_family(t,a,sizeof a-1,6,1,4)==1);
    assert(d2k_plantab_find(t,a,sizeof a-1,0,7,1)==replacement);
    d2k_plantab_free(t);
    puts("area allocation failures preserve installed bindings and revision: PASS");
    return 0;
}
