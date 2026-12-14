/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Necronicle */
#include "tg_general_map.h"
#include <stdio.h>
#include <time.h>

int main(int argc,char **argv) {
    if(argc!=2) return 2;
    FILE *fp=fopen(argv[1],"r");
    if(fp) {
        long long expiry=0,now=time(NULL);
        int fresh=fscanf(fp,"%lld",&expiry)==1 && expiry>now+600 && expiry<=now+86400;
        fclose(fp);
        if(fresh) return 0;
    }
    if(tg_general_map_refresh(argv[1])!=0) {
        fputs("Telegram map refresh failed; previous snapshot retained\n",stderr);
        return 1;
    }
    return 0;
}
