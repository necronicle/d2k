/* SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md. */
static void media_tls(d2k_session *s, const char *name, uint8_t client, uint8_t server, uint64_t now) {
    uint8_t pkt[256]={0x45},buf[2048];
    uint8_t *h=pkt+40;
    size_t l=strlen(name),n=61+l;
    wr16(pkt+2,40+n);pkt[8]=64;pkt[9]=6;
    memcpy(pkt+12,"\xc0\xa8\x01\x43\x01\x02\x03\x04",8);
    pkt[15]=client;pkt[19]=server;
    wr16(pkt+20,60100+client+(unsigned)(now%1000));wr16(pkt+22,443);pkt[32]=0x50;pkt[33]=0x18;
    h[0]=22;h[1]=3;h[2]=1;wr16(h+3,n-5);h[5]=1;wr16(h+7,n-9);
    h[9]=h[10]=3;wr16(h+44,2);wr16(h+46,0x1301);h[48]=1;
    wr16(h+50,l+9);wr16(h+54,l+5);wr16(h+56,l+3);wr16(h+59,l);
    memcpy(h+61,name,l);
    d2k_result result;
    d2k_session_set_hook(s,D2K_HOOK_POSTROUTING);
    d2k_session_packet(s,pkt,40+n,now,buf,sizeof buf,&result);
}
