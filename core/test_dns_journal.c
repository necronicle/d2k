/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "dns_journal.inc"

int main(void) {
    dns_journal_cursor cursor={0};
    dns_journal_hits hits={0};
    const char *older="Mon Nov 23 09:00:00 2026 daemon.warn https-dns-proxy[42]: https://old.example.com failed\n";
    const char *newer="Mon Nov 23 09:00:01 2026 daemon.err tls-dns-proxy[41]: tls://new.example.net timed out\n";
    FILE *text=tmpfile();assert(text);
    fputs(older,text);rewind(text);
    cursor=(dns_journal_cursor){0};
    assert(!journal_scan_text(text,1,&cursor,&hits) && !hits.count);
    fseek(text,0,SEEK_END);fputs(newer,text);rewind(text);
    assert(!journal_scan_text(text,1,&cursor,&hits) && hits.count==1 && !strcmp(hits.names[0],"example.net"));
    rewind(text);assert(!journal_scan_text(text,1,&cursor,&hits) && !hits.count);
    fclose(text);
    char domain[256];
    assert(openwrt_event("Mon Nov 23 09:00:02 2026 daemon.info https-dns-proxy[42]: [W] https://dns.example.org failed",domain));
    assert(!openwrt_event("Mon Nov 23 09:00:02 2026 daemon.info https-dns-proxy[42]: [I] https://dns.example.org failed",domain));
    assert(!openwrt_event("Mon Nov 23 09:00:02 2026 daemon.err unrelated[42]: https://dns.example.org failed",domain));
    assert(journal_cli_domain("W [time] https-dns-proxy: https://dns.cloudflare-\tgateway.com/dns-query timed\tout",domain));
    assert(!strcmp(domain,"cloudflare-gateway.com"));
    cursor=(dns_journal_cursor){0};
    text=tmpfile();assert(text);
    fputs("W [Dec 19 16:00:00] https-dns-proxy: https://old.example.com error\n",text);
    rewind(text);assert(!journal_scan_text(text,0,&cursor,&hits) && !hits.count);
    dns_journal_cursor previous=cursor;
    FILE *tail=tmpfile();assert(tail);
    fputs("W [Dec 19 16:00:01] tls-dns-proxy: tls://dns.example.net failed\n",tail);
    rewind(tail);assert(journal_scan_text(tail,0,&cursor,&hits)==1 && !hits.count);
    fclose(tail);
    cursor=previous;
    fseek(text,0,SEEK_END);
    fputs("W [Dec 19 16:00:01] tls-dns-proxy: tls://dns.example.net\n                    failed\n"
          "W [Dec 19 16:00:02] https-dns-proxy[42]: https://gw.cloudflare-\n                    gateway.com/dns-query timed out\n"
          "E [Dec 19 16:00:03] quic-dns-proxy: quic://dns.example.org failed\n"
          "I [Dec 19 16:00:04] https-dns-proxy: https://ignored.com failed\n"
          "W [Dec 19 16:00:05] not-https-dns-proxy: https://ignored.com failed\n"
          "W [Dec 19 16:00:06] tls-dns-proxy: tls://dns.example.net failed\n",text);
    rewind(text);assert(!journal_scan_text(text,0,&cursor,&hits) && hits.count==3);
    assert(!strcmp(hits.names[0],"example.net") && !strcmp(hits.names[1],"cloudflare-gateway.com") &&
           !strcmp(hits.names[2],"example.org"));
    rewind(text);assert(!journal_scan_text(text,0,&cursor,&hits) && !hits.count);
    fclose(text);
    return 0;
}
