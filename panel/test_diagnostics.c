/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <sys/socket.h>
#include "server.c"
#include <assert.h>
int main(void) {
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
 assert(strstr(output,"\"expected_hosts\":8,\"covered_hosts\":2,\"fresh_hosts\":0"));
 assert(strstr(output,"\"name\":\"instagram.com\",\"addresses\":1,\"state\":\"unverified\""));
 snprintf(sp,sizeof sp,"%s/instagram-dns-verified.tsv",state);
 sf=fopen(sp,"w");assert(sf);
 fprintf(sf,"%lld\ninstagram.com 57.144.248.34\ni.instagram.com 57.144.34.192\n",
       (long long)time(NULL)-3600);fclose(sf);
 b.len=0;diagnostic_instagram_dns(&b,&si);
 assert(strstr(output,"\"expected_hosts\":8,\"covered_hosts\":2,\"fresh_hosts\":1"));
 assert(strstr(output,"\"name\":\"instagram.com\",\"addresses\":1,\"state\":\"fresh\""));
 assert(strstr(output,"\"name\":\"i.instagram.com\",\"addresses\":1,\"state\":\"unverified\""));
 assert(strstr(output,"\"name\":\"graph.instagram.com\",\"addresses\":0,\"state\":\"missing\""));
 assert(!strstr(output,"57.144."));
 sf=fopen(sp,"w");assert(sf);
 fprintf(sf,"%lld\ninstagram.com 57.144.248.34\n",(long long)time(NULL)-4*86400);fclose(sf);
 b.len=0;diagnostic_instagram_dns(&b,&si);
 assert(strstr(output,"\"name\":\"instagram.com\",\"addresses\":1,\"state\":\"stale\""));
 const char *all_instagram=
     "instagram.com 57.144.248.34\nwww.instagram.com 57.144.248.34\n"
     "graph.instagram.com 57.144.248.192\napi.instagram.com 57.144.248.192\n"
     "i.instagram.com 57.144.248.192\ninstagram.c10r.instagram.com 57.144.248.192\n"
     "static.cdninstagram.com 57.144.248.192\nscontent.cdninstagram.com 57.144.248.192\n";
 sf=fopen(sp,"w");assert(sf);
 fprintf(sf,"%lld\n%s",(long long)time(NULL)-3600,all_instagram);fclose(sf);
 snprintf(sp,sizeof sp,"%s/instagram-ip-hosts.tsv",state);
 sf=fopen(sp,"w");assert(sf);fputs(all_instagram,sf);
 fputs("web.whatsapp.com 57.144.245.32\n",sf);fclose(sf);
 b.len=0;diagnostic_instagram_dns(&b,&si);
 assert(strstr(output,"\"expected_hosts\":8,\"covered_hosts\":8,\"fresh_hosts\":8"));
 assert(strstr(output,"\"all_present\":true,\"all_fresh\":true"));
 assert(strstr(output,"\"hosts_owned\":9")&&!strstr(output,"web.whatsapp.com"));
 snprintf(sp,sizeof sp,"%s/instagram-dns-verified.tsv",state);
 unlink(sp);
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
 assert(api_diagnostics(sv[0],&c,good,"POST","enable")==0);
 char buf[2048];ssize_t n=read(sv[1],buf,sizeof buf-1);assert(n>0);buf[n]=0;assert(strstr(buf,"200 OK"));assert(d2k_diag_enabled(dir));
 assert(api_diagnostics(sv[0],&c,"POST / HTTP/1.1\r\nHost: localhost\r\n\r\n","POST","disable")==0);
 n=read(sv[1],buf,sizeof buf-1);assert(n>0);buf[n]=0;assert(strstr(buf,"403"));assert(d2k_diag_enabled(dir));
 assert(api_diagnostics(sv[0],&c,good,"POST","disable")==0);
 n=read(sv[1],buf,sizeof buf-1);assert(n>0);assert(!d2k_diag_enabled(dir));
 assert(api_diagnostics(sv[0],&c,"","GET","download")==0);
 n=read(sv[1],buf,sizeof buf-1);assert(n>0);buf[n]=0;
 assert(strstr(buf,"Content-Disposition: attachment") && strstr(buf,"heartbeat_age_ms"));
 close(sv[0]);close(sv[1]);rmdir(dir);puts("diagnostic panel controls PASS");
}
