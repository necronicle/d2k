/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <sys/socket.h>
#include "server.c"
#include <assert.h>
static void test_stream_boundaries(void) {
    FILE *out=tmpfile();assert(out);
    FILE *f=tmpfile();assert(f);
    for(int i=0;i<4089;i++) fputc('a',f);
    fputs("\nToKeN=PRIVATE\n",f);
    for(int i=0;i<5000;i++) fputc('b',f);
    fputs("PRIVATE\nlast line",f);
    struct export_log log={.file=f,.length=(size_t)ftell(f)};
    rewind(f);
    assert(!stream_export_log(fileno(out),&log,monotonic_ms()+1000));
    rewind(out);
    char data[10000];
    assert(log.length<sizeof data);
    assert(fread(data,1,sizeof data,out)==log.length);
    data[log.length]=0;
    assert(data[4088]=='a' && !strstr(data,"PRIVATE") && strstr(data,"last line"));
    fclose(f);fclose(out);
}

int main(void) {
 test_stream_boundaries();
 FILE *fixture=tmpfile();assert(fixture);
 fputs("2026-11-20 18:25:01 d2k-tg-watchdog: probe failed: curl_rc=28 http=000 secret-string\n",fixture);
 fputs("2026-11-20 18:25:02 arbitrary secret-string\n",fixture);rewind(fixture);
 char output[4096]={0};panel_buf b={.p=output,.cap=sizeof output};
 diagnostic_tunnel_events(&b,fixture);fclose(fixture);
 assert(strstr(output,"18:25:01")&&strstr(output,"curl_rc=28")&&!strstr(output,"secret-string"));
 fixture=tmpfile();assert(fixture);
 fputs("2026-11-21 18:27:01 движок неполон (датапат: нет, контроллер: да, правила ... private-address)\n",fixture);
 fputs("2026-11-21 18:27:04 движок восстановлен: датапат pid 123 контроллер pid 456\n",fixture);
 rewind(fixture);b.len=0;diagnostic_service_events(&b,fixture);fclose(fixture);
 assert(strstr(output,"18:27:01 datapath_down") && strstr(output,"18:27:04 recovered"));
 assert(!strstr(output,"private-address") && !strstr(output,"123"));
 fixture=tmpfile();assert(fixture);fputs("2000 52 3 2 65535 4 5 100 1\n",fixture);rewind(fixture);
 b.len=0;diagnostic_queue(&b,fixture,2000);fclose(fixture);
 assert(strstr(output,"\"bound\":true")&&strstr(output,"\"userspace_drops\":5"));
 /* Обновление Instagram/WhatsApp-адресов: без отметки успеха диагностика обязана
    сказать never — иначе разбор «приложение не грузит вход» идёт по ложному следу
    блокировки DPI, хотя адреса просто никогда не обновлялись. */
 char state[]="/tmp/d2k-diag-instagram-XXXXXX";assert(mkdtemp(state));
 d2k_panel_config si={.state_dir=state};
 b.len=0;diagnostic_instagram_dns(&b,&si);
 assert(strstr(output,"\"instagram_dns\":{\"state\":\"never\""));
 assert(strstr(output,"\"last_success_epoch\":null")&&strstr(output,"\"hosts_owned\":0"));
 char sp[512];snprintf(sp,sizeof sp,"%s/instagram-dns-last-success",state);
 FILE *sf=fopen(sp,"w");assert(sf);
 fprintf(sf,"2026-12-10\n%lld\n",(long long)time(NULL)-3600);fclose(sf);
 snprintf(sp,sizeof sp,"%s/instagram-ip-hosts.tsv",state);
 sf=fopen(sp,"w");assert(sf);
 fputs("instagram.com 57.144.248.34\ni.instagram.com 57.144.248.192\n",sf);fclose(sf);
 b.len=0;diagnostic_instagram_dns(&b,&si);
 assert(strstr(output,"\"state\":\"fresh\"")&&strstr(output,"\"last_success_age_hours\":1"));
 assert(strstr(output,"\"hosts_owned\":2"));
 assert(!strstr(output,"\"coverage\"")&&!strstr(output,"57.144."));
 snprintf(sp,sizeof sp,"%s/instagram-dns-last-success",state);
 sf=fopen(sp,"w");assert(sf);
 fprintf(sf,"2026-11-01\n%lld\n",(long long)time(NULL)-30*86400);fclose(sf);
 b.len=0;diagnostic_instagram_dns(&b,&si);
 assert(strstr(output,"\"state\":\"stale\""));
 snprintf(sp,sizeof sp,"%s/instagram-ip-hosts.tsv",state);unlink(sp);
 snprintf(sp,sizeof sp,"%s/instagram-dns-last-success",state);unlink(sp);
 rmdir(state);
 char dir[]="/tmp/d2k-diag-panel-XXXXXX";assert(mkdtemp(dir));
 d2k_panel_config c={.control_enabled=1,.diagnostics_dir=dir};
 int sv[2];assert(socketpair(AF_UNIX,SOCK_STREAM,0,sv)==0);
 const char *good="POST / HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\n\r\n";
 c.log_dir=dir;
 assert(api_diagnostics(sv[0],&c,good,"POST","download")==0);
 char buf[4096];shutdown(sv[0],SHUT_WR);
 ssize_t n=recv(sv[1],buf,sizeof buf-1,MSG_WAITALL);assert(n>0);buf[n]=0;
 assert(strstr(buf,"Content-Disposition: attachment") && strstr(buf,"heartbeat_age_ms"));
 assert(strstr(buf,"[unavailable]") && !d2k_diag_enabled(dir));
 close(sv[0]);close(sv[1]);rmdir(dir);puts("diagnostic log download PASS");
}
