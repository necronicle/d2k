/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.0 AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <unistd.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

static char ct_fixture[] = "/tmp/d2k-ct-table-XXXXXX";
static pthread_mutex_t ct_reads_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned ct_reads;
static pthread_t ct_test_main;
static pthread_key_t ct_exit_key;
static int ct_worker_exited;
static void mark_worker_exit(void *unused) {
    (void)unused;
    ct_worker_exited = 1; /* observed only after join */
}
#define CT_REFRESH_MS 60000
static FILE *fixture_fopen(const char *path, const char *mode) {
    if (!strcmp(path, "/proc/net/nf_conntrack")) {
        pthread_mutex_lock(&ct_reads_lock);
        if (pthread_equal(pthread_self(), ct_test_main)) abort();
        pthread_setspecific(ct_exit_key, &ct_exit_key);
        ct_reads++;
        pthread_mutex_unlock(&ct_reads_lock);
        path = ct_fixture;
    }
    return fopen(path, mode);
}
#define fopen fixture_fopen

static int journal_pipe_result;
static int journal_test_pipe(int output[2]) {
    return pipe(output) < 0 ? -1 : journal_pipe_result;
}
static char diagnostic_test_dir[]="/tmp/d2k-diag-runtime-XXXXXX";
#define D2K_DIAG_DIR diagnostic_test_dir
#define main d2kc_test_main
#define pipe journal_test_pipe
/* Supply a local log line in the child instead of requiring router tools. */
#define execl(...) execl("/bin/echo", "echo", "journal entry", (char *)NULL)
#include "d2kc.c"
#undef fopen
#undef execl
#undef pipe
#undef main
#include <assert.h>
#include <sys/resource.h>
#include "../panel/server.h"
/* Этап 45: соседи по conntrack. Счётчики — за всё время жизни записи; байты
   TCP включают заголовки, у которых нет нижней оценки содержимого: IPv4 — до
   60 + 60 байт, IPv6 — без верхней границы (заголовки расширения). Ответ
   данными засчитывается только доказанный; иначе «не доказан», не «нет». */
static d2k_ct_tuple peer_tuple(uint8_t fam, uint8_t proto, uint16_t sport, uint16_t dport) {
    d2k_ct_tuple t; memset(&t, 0, sizeof t);
    t.family = fam; t.proto = proto;
    t.src[0] = 10; t.src[3] = 1; t.dst[0] = 10; t.dst[3] = 2;
    t.sport_be[0] = (uint8_t)(sport >> 8); t.sport_be[1] = (uint8_t)sport;
    t.dport_be[0] = (uint8_t)(dport >> 8); t.dport_be[1] = (uint8_t)dport;
    return t;
}
static void peer_feed(peers_ctx *c, d2k_ct_tuple t, int known, uint64_t pkts, uint64_t bytes) {
    d2k_ct_info i; memset(&i, 0, sizeof i);
    i.counters_known = known; i.reply_pkts = pkts; i.reply_bytes = bytes; i.orig_pkts = pkts;
    (void)peers_cb(c, &t, &i);
}
static void test_peers_counters(void) {
    d2k_ct_tuple self = peer_tuple(4, 6, 40000, 443);
    peers_ctx c = { &self, 0, 0, 0 };
    peer_feed(&c, self, 1, 9, 9000);                                   /* сам поток — не сосед */
    peer_feed(&c, peer_tuple(4, 6, 40001, 443), 1, 5, 5 * 52);         /* ACK с отметками времени */
    peer_feed(&c, peer_tuple(4, 6, 40002, 443), 1, 10, 10 * 72);      /* ACK с SACK: 72 > 60, данных нет */
    peer_feed(&c, peer_tuple(4, 6, 40003, 443), 1, 3, 3 * 40 + 2800);  /* данные доказаны: > 3 × 120 */
    peer_feed(&c, peer_tuple(4, 6, 40004, 443), 0, 0, 0);             /* счётчиков нет */
    peer_feed(&c, peer_tuple(4, 6, 40005, 8443), 1, 3, 9000);          /* другой порт сервера */
    assert(c.flows == 4 && c.judged == 3);
    assert(c.answered == 1 && "ACK с опциями (72 байта) засчитан ответом данными");
    /* IPv6: заголовки расширения не ограничены — байты данных не доказывают. */
    d2k_ct_tuple s6 = peer_tuple(6, 6, 40000, 443);
    peers_ctx c6 = { &s6, 0, 0, 0 };
    peer_feed(&c6, peer_tuple(6, 6, 40001, 443), 1, 1, 1500);
    assert(c6.flows == 1 && c6.judged == 1 && c6.answered == 0);
    /* UDP: датаграмма сервера за время жизни записи — ответ; ни одной — нет. */
    d2k_ct_tuple su = peer_tuple(4, 17, 40000, 27015);
    peers_ctx cu = { &su, 0, 0, 0 };
    peer_feed(&cu, peer_tuple(4, 17, 40001, 27015), 1, 1, 28);
    peer_feed(&cu, peer_tuple(4, 17, 40002, 27015), 1, 0, 0);
    assert(cu.flows == 2 && cu.judged == 2 && cu.answered == 1);
    puts("ct peers: answer only when proven over the record lifetime PASS");
}
static int open_fd_count(void) {
    DIR *fds = opendir("/proc/self/fd");
    if (!fds) fds = opendir("/dev/fd");
    assert(fds);
    int count = 0;
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(fds)) != NULL) {
        if (entry->d_name[0] >= '0' && entry->d_name[0] <= '9') count++;
    }
    assert(errno == 0);
    assert(closedir(fds) == 0);
    return count;
}

static void test_journal_text_snapshot_fds(int pipe_result) {
    int before = open_fd_count();
    int successes = 0;
    journal_pipe_result = pipe_result;
    for (int i = 0; i < 100; i++) {
        dns_journal_cursor cursor = {0};
        dns_journal_hits hits = {0};
        if (journal_text_snapshot(1, 1, &cursor, &hits) == 0 && cursor.ready)
            successes++;
    }
    int after = open_fd_count();
    fprintf(stderr, "journal snapshot pipe=%d: %d/100 succeeded, FD %d -> %d\n",
            pipe_result, successes, before, after);
    assert(after == before && successes == 100);
}

static void write_ct_row(FILE *fp, unsigned port, unsigned bytes) {
    fprintf(fp, "ipv4 2 tcp 6 30 ESTABLISHED src=10.0.0.1 dst=10.0.0.2 "
            "sport=%u dport=443 packets=0 bytes=0 src=10.0.0.2 dst=10.0.0.1 "
            "sport=443 dport=%u packets=%u bytes=%u\n", port, port, bytes != 0, bytes);
}

static void wait_for_ct_scan(void) {
    alarm(5);
    ct_worker_start();
    for (;;) {
        pthread_mutex_lock(&ct_lock);
        int ready = ct_current != NULL;
        pthread_mutex_unlock(&ct_lock);
        if (ready) break;
        struct timespec pause = {0, 1000000};
        nanosleep(&pause, NULL);
    }
    alarm(0);
}

static void test_ct_worker_stop(void) {
    alarm(5); /* test refresh interval is one minute */
    ct_worker_stop();
    alarm(0);
    assert(ct_worker_exited && !ct_running && !ct_current);
    ct_worker_exited = 0;
}

static void test_ct_shared_reads(void) {
    for (unsigned i = 0; i < 64; i++) {
        d2k_ct_tuple t = peer_tuple(4, 6, 40000 + i, 443);
        d2k_ct_info out;
        assert(ct_query_live(&t, &out) == 0 && out.counters_known);
        assert(out.reply_bytes == i && out.orig_pkts == 0);
    }
    pthread_mutex_lock(&ct_reads_lock);
    assert(ct_reads == 1);
    pthread_mutex_unlock(&ct_reads_lock);
}

static void test_ct_duplicate_volume(void) {
    d2k_ct_info out;
    d2k_ct_tuple t = peer_tuple(4, 6, 40001, 443);
    assert(ct_query_live(&t, &out) == 0 && out.reply_bytes == 1);
    assert(ct_snapshot_lookup(&t,&out) && out.reply_pkts);
}

/* A newly opened UDP socket can reuse a tuple in the last proc scan.
   Sample age alone cannot connect that reply to the new socket. */
static void test_ct_udp_snapshot(void) {
    d2k_ct_tuple t=peer_tuple(4,17,40100,50004);
    int64_t start=now_ms()-20;
    pthread_mutex_lock(&ct_lock);
    ct_current->started_ms=start;
    pthread_mutex_unlock(&ct_lock);
    d2k_ct_info info={0};
    assert(ct_snapshot_lookup(&t,&info) && info.reply_pkts==7);
    assert(ct_query_udp_snapshot(&t,start+1,&info)!=0);
    assert(ct_query_udp_snapshot(&t,start,&info)!=0);
    assert(!ct_query_udp_snapshot(&t,start-1,&info) && info.reply_pkts==7);
    d2k_ct_tuple dup=peer_tuple(4,17,40102,50004);
    assert(ct_query_udp_snapshot(&dup,start-1,&info)!=0);
    d2k_ct_tuple reversed={.family=4,.proto=17};
    memcpy(reversed.src,t.dst,4);memcpy(reversed.dst,t.src,4);
    memcpy(reversed.sport_be,t.dport_be,2);memcpy(reversed.dport_be,t.sport_be,2);
    assert(ct_query_udp_snapshot(&reversed,start-1,&info)!=0);
}

static void assert_ct_unknown(void) {
    d2k_ct_tuple t = peer_tuple(4, 6, 40001, 443);
    d2k_ct_info out = {.counters_known = 1};
    assert(ct_query_live(&t, &out) == -1 && !out.counters_known);
    assert(!ct_snapshot_lookup(&t,&out));
}

static void voice_row(FILE *fp, unsigned client, unsigned port) {
    fprintf(fp, "ipv4 2 udp 17 30 src=10.0.0.%u dst=10.0.0.2 "
            "sport=%u dport=50004 packets=8 bytes=800 src=10.0.0.2 dst=10.0.0.%u "
            "sport=50004 dport=%u packets=7 bytes=700\n",client,port,client,port);
}

/* Only the worker reads the file. Advance the published counters in place
   between samples to cover port reuse, empty datagrams and counter resets. */
static int advance_voice(const d2k_ct_tuple *t, d2k_voice_progress *p,
                         unsigned tx, unsigned rx, unsigned size) {
    pthread_mutex_lock(&ct_lock);
    unsigned matches=0;
    for (size_t i=0; i<ct_current->count; i++) {
        ct_proc_row *row=&ct_current->entries[i].row;
        if (!ct_tuple_equal(&row->side[0],t)) continue;
        matches++;
        row->pkts[0]+=tx; row->pkts[1]+=rx;
        row->bytes[0]+=tx*size; row->bytes[1]+=rx*size;
    }
    ct_current->started_ms++;
    pthread_mutex_unlock(&ct_lock);
    assert(matches==1);
    return ct_voice_progress(t,p);
}

static void test_voice_snapshots(void) {
    d2k_ct_tuple t=peer_tuple(4,17,40100,50004);
    d2k_voice_progress p={0};
    pthread_mutex_lock(&ct_lock);
    ct_current->started_ms=now_ms()-200;
    p.sampled_ms=ct_current->started_ms;
    pthread_mutex_unlock(&ct_lock);
    assert(!ct_voice_progress(&t,&p) && !p.known); /* predates trial */
    assert(!advance_voice(&t,&p,0,0,0) && p.known && !p.moving);
    assert(!advance_voice(&t,&p,1,1,28) && !p.moving);
    assert(!advance_voice(&t,&p,1,0,180) && !p.moving);
    assert(!advance_voice(&t,&p,0,1,180) && !p.moving);
    assert(!advance_voice(&t,&p,1,1,29));
    assert(!advance_voice(&t,&p,1,1,29) && !p.moving); /* repeated keepalive */
    assert(!advance_voice(&t,&p,1,1,40) && !p.moving); /* headers only */
    assert(!advance_voice(&t,&p,1,1,180) && p.moving);
    assert(!ct_voice_progress(&t,&p) && p.moving); /* same snapshot */
    assert(!advance_voice(&t,&p,0,0,0) && !p.moving);
    /* Local WebRTC call on hold. RTCP and ICE each added two packets
       per direction in successive 564 ms samples, with no audio frames. */
    p.sampled_ms-=563;
    assert(!advance_voice(&t,&p,2,2,78));
    p.sampled_ms-=563;
    assert(!advance_voice(&t,&p,2,2,116) && !p.moving);
    /* The Opus packet duration bound applies to each direction and to
       the actual elapsed time, not the nominal polling interval. */
    p.sampled_ms-=499;
    assert(!advance_voice(&t,&p,4,3,116) && !p.moving);
    p.sampled_ms-=499;
    assert(!advance_voice(&t,&p,3,4,116) && !p.moving);
    p.sampled_ms-=599;
    assert(!advance_voice(&t,&p,4,4,116) && !p.moving);
    p.sampled_ms-=499;
    assert(!advance_voice(&t,&p,4,4,116) && p.moving);
    p.sampled_ms-=599;
    assert(advance_voice(&t,&p,5,5,116));
    assert(!advance_voice(&t,&p,0,0,0) && !p.moving);
    assert(!advance_voice(&t,&p,6,6,180));
    assert(advance_voice(&t,&p,6,6,180));
    pthread_mutex_lock(&ct_lock);
    ct_current->complete=0;
    pthread_mutex_unlock(&ct_lock);
    assert(!ct_voice_progress(&t,&p) && !p.known);
    pthread_mutex_lock(&ct_lock);
    ct_current->complete=1;
    pthread_mutex_unlock(&ct_lock);
    assert(!advance_voice(&t,&p,6,6,180) && p.known && !p.moving);
    assert(!advance_voice(&t,&p,6,6,180));
    p.sampled_ms-=CT_MAX_AGE_MS;
    assert(!advance_voice(&t,&p,6,6,180) && !p.moving);
    p.rx_pkts+=1000; p.rx_bytes+=180000;
    assert(!advance_voice(&t,&p,2,2,180) && !p.moving);
    d2k_ct_tuple absent=peer_tuple(4,17,40103,50004);
    d2k_voice_progress other={0};
    assert(!ct_voice_progress(&absent,&other) && !other.known);
    other=(d2k_voice_progress){0};
    d2k_ct_tuple duplicate=peer_tuple(4,17,40102,50004);
    assert(!ct_voice_progress(&duplicate,&other) && !other.known);
}

static void test_ct_stale(void) {
    pthread_mutex_lock(&ct_lock);
    ct_current->started_ms = now_ms() - CT_MAX_AGE_MS - 1;
    pthread_mutex_unlock(&ct_lock);
    assert_ct_unknown();
}

static void test_ct_overflow(int byte_limit) {
    FILE *fp = fopen(ct_fixture, "w");
    assert(fp);
    write_ct_row(fp, 40001, 1);
    char padding[1025];
    memset(padding, ' ', sizeof padding);
    padding[sizeof padding-2] = '\n';
    padding[sizeof padding-1] = 0;
    for (unsigned i = 0; i < (byte_limit ? CT_MAX_BYTES / 1024 : CT_MAX_ROWS); i++)
        fputs(byte_limit ? padding : "other\n", fp);
    assert(!fclose(fp));
    wait_for_ct_scan();
    pthread_mutex_lock(&ct_lock);
    assert(!ct_current->complete && ct_current->count == 1);
    pthread_mutex_unlock(&ct_lock);
    assert_ct_unknown();
    test_ct_worker_stop();
}

static void test_ct_snapshots(void) {
    ct_test_main = pthread_self();
    assert(!pthread_key_create(&ct_exit_key, mark_worker_exit));
    int fd = mkstemp(ct_fixture);
    assert(fd >= 0);
    FILE *fp = fdopen(fd, "w");
    assert(fp);
    write_ct_row(fp, 40001, 0);
    for (unsigned i = 0; i < 64; i++) write_ct_row(fp, 40000 + i, i);
    write_ct_row(fp, 40001, 0);
    voice_row(fp,1,40100);
    voice_row(fp,3,40103);
    voice_row(fp,1,40102);
    voice_row(fp,1,40102);
    assert(!fclose(fp));
    wait_for_ct_scan();
    test_ct_shared_reads();
    test_ct_duplicate_volume();
    test_ct_udp_snapshot();
    test_voice_snapshots();
    test_ct_stale();
    test_ct_worker_stop();
    test_ct_overflow(0);
    test_ct_overflow(1);
    assert(!unlink(ct_fixture));
    wait_for_ct_scan();
    assert_ct_unknown();
    test_ct_worker_stop();
    assert(!pthread_key_delete(ct_exit_key));
    puts("conntrack snapshot PASS");
}

static const char private_target[]="private-target.example";
static void baseline_download(const char *live,char *reply,size_t size) {
    int sv[2];
    assert(socketpair(AF_UNIX,SOCK_STREAM,0,sv)==0);
    char health[512];
    assert(!d2k_diag_path(health,sizeof health,D2K_DIAG_DIR,"d2kpanel.health"));
    d2k_panel_config cfg={.control_enabled=1,.diagnostics_dir=D2K_DIAG_DIR,
                          .log_dir=D2K_DIAG_DIR,.live_path=live,.health_path=health};
    const char req[]="POST /api/diagnostics?download HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nContent-Length: 0\r\n\r\n";
    assert(write(sv[0],req,sizeof req-1)==sizeof req-1);
    assert(!d2k_panel_handle_fd(sv[1],&cfg));
    close(sv[1]);
    size_t used=0;
    ssize_t n;
    while ((n=read(sv[0],reply+used,size-used-1))>0) used+=(size_t)n;
    assert(n==0 && used<size-1);
    reply[used]=0;
    close(sv[0]);
    assert(strstr(reply,"Content-Disposition: attachment") && strstr(reply,"d2k-logs.txt"));
    assert(strstr(reply,"\"router_at_download\":") && !d2k_diag_enabled(D2K_DIAG_DIR));
    assert(!strstr(reply,private_target) && !strstr(reply,"secret-token"));
}

static void test_live_error_download(d2k_sched *s,const char *live) {
    char reply[8192],missing[512];
    assert(!d2k_diag_path(missing,sizeof missing,D2K_DIAG_DIR,"missing/live.json"));
    publish_live(s,missing,private_target,1000);
    publish_live(s,missing,private_target,60999);

    struct rlimit saved,limit;
    assert(!getrlimit(RLIMIT_FSIZE,&saved));
    limit=saved;
    limit.rlim_cur=400; /* journal fits; the live JSON does not */
    void (*previous)(int)=signal(SIGXFSZ,SIG_IGN);
    assert(previous!=SIG_ERR && !setrlimit(RLIMIT_FSIZE,&limit));
    publish_live(s,live,private_target,1001);
    publish_live(s,live,private_target,1002);
    assert(!setrlimit(RLIMIT_FSIZE,&saved) && signal(SIGXFSZ,previous)!=SIG_ERR);
    char expected[64];
    snprintf(expected,sizeof expected,"live.write errno=%d",EFBIG);
    baseline_download(live,reply,sizeof reply);
    char *first=strstr(reply,expected);
    assert(first && !strstr(first+1,expected));
    first=strstr(reply,"live.create errno=");
    assert(first && !strstr(first+1,"live.create errno="));
    assert(!mkdir(live,0700));
    publish_live(s,live,private_target,2000);
    assert(!rmdir(live));
    publish_live(s,missing,private_target,61000);
    publish_live(s,live,private_target,61001);
    baseline_download(live,reply,sizeof reply);
    first=strstr(reply,"live.create errno=");
    assert(first && strstr(first+1,"live.create errno=") && strstr(reply,"live.rename errno="));
    assert(strstr(reply,"\"age_s\":"));
}

static void test_restart_and_stale_download(const char *live) {
    char hp[512],dp[512],reply[8192];
    assert(!d2k_diag_path(hp,sizeof hp,D2K_DIAG_DIR,"d2kc.health"));
    assert(!d2k_diag_path(dp,sizeof dp,D2K_DIAG_DIR,"d2kd.health"));
    pid_t child=fork();
    assert(child>=0);
    if (!child) {
        d2k_life_start(D2K_DIAG_DIR,hp,"d2kc");
        assert(!d2k_runtime_heartbeat(hp,private_target,1,1,1));
        struct sigaction term={0};
        term.sa_sigaction=on_signal;
        term.sa_flags=SA_SIGINFO;
        sigemptyset(&term.sa_mask);
        assert(!sigaction(SIGTERM,&term,NULL) && !raise(SIGTERM));
        controller_stop_event(0,0);
        _exit(0);
    }
    int status;
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    d2k_life_start(D2K_DIAG_DIR,hp,"d2kc");
    assert(!d2k_runtime_heartbeat(hp,private_target,1,1,1));
    d2k_health h;
    assert(!d2k_health_read(hp,&h));
    FILE *f=fopen(dp,"w");assert(f);
    fprintf(f,"D2KH1 %ld %llu %llu %s dp-version 1 secret-token 1 1 1\n",
            h.pid,h.ticks,h.ms-D2K_HEARTBEAT_STALE_MS-1,h.boot);
    assert(!fclose(f));
    d2k_panel_config cfg={.health_path=hp,.diagnostics_dir=D2K_DIAG_DIR};
    d2k_panel_health_tick(&cfg);
    baseline_download(live,reply,sizeof reply);
    char oldpid[128],newpid[128];
    snprintf(oldpid,sizeof oldpid,"d2kc pid=%ld version=%s stop.signal code=%d",
             (long)child,D2K_RELEASE_ID,SIGTERM);
    snprintf(newpid,sizeof newpid,"d2kc pid=%ld version=%s restart",(long)getpid(),D2K_RELEASE_ID);
    char *stop=strstr(reply,oldpid),*start=strstr(reply,newpid);
    assert(stop && start && stop<start);
    assert(strstr(reply,"\"d2kc\":{\"state\":\"running\""));
    assert(strstr(reply,"\"d2kd\":{\"state\":\"heartbeat_stale\""));
    assert(strstr(reply,"dp-version heartbeat_stale") && strstr(reply,"\"heartbeat_age_ms\":"));
    assert(!unlink(hp) && !unlink(dp));
}

static void test_lifecycle_size(const char *path) {
    for (int i=0;i<1200;i++) {
        struct stat st;
        assert(!d2k_life_event(D2K_DIAG_DIR,"d2kc",i+1,"dev","stop.signal",15));
        assert(!stat(path,&st) && st.st_size<=D2K_LIFE_LIMIT);
    }
    FILE *f=fopen(path,"r");assert(f);
    char line[256];
    assert(fgets(line,sizeof line,f) && !strstr(line,"pid=1 "));
    while (fgets(line,sizeof line,f)) { assert(strchr(line,'\n')); }
    assert(strstr(line,"pid=1200 ") && !fclose(f));
}

static void test_meta_observation(void) {
    char directory[]="/tmp/d2k-meta-hosts-XXXXXX",live[128],path[160],line[256];
    assert(mkdtemp(directory));
    snprintf(live,sizeof live,"%s/live.json",directory);
    snprintf(path,sizeof path,"%s.meta-hosts",live);
    observe_meta_name("keep.instagram.com");
    observe_meta_name("scontent-FRA3-1.cdninstagram.com");
    observe_meta_name("scontent-fra3-1.cdninstagram.com");
    observe_meta_name("video-ams4-1.xx.fbcdn.net");
    observe_meta_name("video-ams4-1.xx.fbcdn.net.example.org");
    observe_meta_name("TEST-GATEWAY.instagram.com");
    observe_meta_name("i-fallback.instagram.com");
    observe_meta_name("graph-fallback.instagram.com");
    observe_meta_name("test-gateway.instagram.com.example.org");
    for(int i=1;i<=(int)D2K_META_RECENT_NAMES;i++){
        char media[64];
        snprintf(media,sizeof media,"scontent-test-%d.cdninstagram.com",i);
        observe_meta_name(media);
    }
    observe_meta_name("abc-NETSEER-IPADDR-ASSOC.xx.fbcdn.net");
    observe_meta_name("video-netseer-ipaddr-assoc.xx.fbcdn.net");
    assert(publish_meta_names(live)==0);
    FILE *fp=fopen(path,"r");assert(fp);
    assert(fgets(line,sizeof line,fp)&&!strcmp(line,"test-gateway.instagram.com\n"));
    assert(fgets(line,sizeof line,fp)&&!strcmp(line,"i-fallback.instagram.com\n"));
    assert(fgets(line,sizeof line,fp)&&!strcmp(line,"graph-fallback.instagram.com\n"));
    for(int i=(int)D2K_META_RECENT_NAMES;i>(int)D2K_META_RECENT_NAMES-4;i--){
        char expected[64];
        snprintf(expected,sizeof expected,"scontent-test-%d.cdninstagram.com\n",i);
        assert(fgets(line,sizeof line,fp)&&!strcmp(line,expected));
    }
    assert(fgets(line,sizeof line,fp)&&!strcmp(line,"keep.instagram.com\n"));
    assert(!fgets(line,sizeof line,fp));
    assert(!fclose(fp));
    observe_meta_name("www.instagram.com");
    observe_meta_name("test-gateway.instagram.com");
    observe_meta_name("API-V2.instagram.com");
    observe_meta_name("edge-new.cdninstagram.com");
    observe_meta_name("assets-new.xx.fbcdn.net");
    observe_meta_name("media-new.whatsapp.net");
    observe_meta_name("chat-new.whatsapp.com");
    observe_meta_name("notinstagram.com");
    observe_meta_name("broken..instagram.com");
    assert(publish_meta_names(live)==0);
    fp=fopen(path,"r");assert(fp);
    char names[2048]={0};
    assert(fread(names,1,sizeof names-1,fp)>0);
    assert(!fclose(fp));
    assert(strstr(names,"api-v2.instagram.com\n"));
    assert(strstr(names,"edge-new.cdninstagram.com\n"));
    assert(strstr(names,"assets-new.xx.fbcdn.net\n"));
    assert(!strstr(names,"media-new.whatsapp.net\n"));
    assert(!strstr(names,"chat-new.whatsapp.com\n"));
    assert(!strstr(names,"www.instagram.com\n"));
    assert(!strstr(names,"notinstagram.com\n")&&!strstr(names,"broken..instagram.com\n"));
    assert(!unlink(path)&&!rmdir(directory));
    puts("Meta hostname observation PASS");
}

int main(void) {
    test_meta_observation();
    test_ct_snapshots();
    test_journal_text_snapshot_fds(0);
    test_journal_text_snapshot_fds(1);
    test_peers_counters();
    assert(mkdtemp(diagnostic_test_dir));
    d2k_catalog cat={0};d2k_sched *s=d2k_sched_new(&cat,-1,0);assert(s);
    char live[512],journal[512];
    assert(!d2k_diag_path(live,sizeof live,D2K_DIAG_DIR,"live.json"));
    assert(!d2k_diag_path(journal,sizeof journal,D2K_DIAG_DIR,"lifecycle.log"));
    test_live_error_download(s,live);
    test_restart_and_stale_download(live);
    test_lifecycle_size(journal);
    assert(!unlink(live) && !unlink(journal));
    /* Downloads now read current logs directly, without a recording session.
       Each request must release FDs and see the newest complete record. */
    char log[512],report[512],reply[8192];
    assert(!d2k_diag_path(log,sizeof log,D2K_DIAG_DIR,"d2kc.log"));
    assert(!d2k_diag_path(report,sizeof report,D2K_DIAG_DIR,"report.json"));
    int before=open_fd_count();
    for(int i=0;i<10;i++) {
        FILE *fp=fopen(log,"w");assert(fp);
        char row[64];
        snprintf(row,sizeof row,"controller event %02d",i);
        assert(fprintf(fp,"%s\n",row)>0 && !fclose(fp));
        baseline_download(live,reply,sizeof reply);
        assert(strstr(reply,row) && strstr(reply,"===== d2kc.log ====="));
        assert(strstr(reply,"\"live_snapshot\":null"));
        assert(access(report,F_OK)<0 && errno==ENOENT);
        assert(open_fd_count()==before);
    }
    assert(!unlink(log));
    d2k_sched_free(s);d2k_catalog_free(&cat);assert(rmdir(D2K_DIAG_DIR)==0);
    puts("diagnostic runtime lifecycle/current logs/FD release PASS");return 0;
}
