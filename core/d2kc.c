/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.0 AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* d2kc.c — контроллер d2k на C: цикл событий поверх планировщика.
 *
 * Заменяет Go-процесс `d2k serve` (cmd/d2k, internal/controller). Делает ровно
 * три вещи и ничего сверх: держит связь с датапатом, отдаёт его события
 * планировщику (core/sched.c) и время от времени сохраняет каталог на диск.
 * Подбор, развилка по транспорту и запись знания — там, не здесь.
 *
 * ЦИКЛ НЕ БЛОКИРУЕТСЯ. poll() на двух дескрипторах: связь с датапатом и
 * будилка планировщика (рабочий поток, закончив сетевой оракул, пишет в неё
 * байт). Потолок ожидания — период тика: задачам нужно время, а не только
 * события (истёкшие сроки, отдых после неудачи), ровно та же причина, по
 * которой Go-сторона завела тикер рядом с событиями.
 *
 * КАТАЛОГ ПИШЕТСЯ АТОМАРНО. d2k_catalog_save пишет прямо в файл (см. её
 * doc-комментарий: атомарность в её контракт не входит и принадлежит тому,
 * кто решает КОГДА писать) — значит здесь: пишем во временный файл рядом,
 * fsync, rename. Оборванная запись каталога стоила бы всего накопленного
 * знания разом, а падение питания на роутере — обычное дело.
 */
/* Файл включают и как текст в составные тесты — после системных заголовков,
   где glibc (с 2026) уже задал _POSIX_C_SOURCE сам: голый #define там —
   переопределение под -Werror (CI 22.10.2026). Отдельной единицей трансляции
   значение задаётся как прежде. */
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "../runtime/d2k_lifecycle.h"
#include "../runtime/d2k_meta_names.h"
#include "d2k_crypto.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/wait.h>

#include "d2k_contract.h"
#include "d2k_cpuquota.h"
#include "d2k_sched.h"
#ifdef D2K_DNS_PILOT
#include "d2k_dns_runtime.h"
#include "tcp16.h"
#include "d2k_journal.h"
#define DNS_EXTRA_FDS D2K_DNS_FDS
#else
#define DNS_EXTRA_FDS 0
#endif
#include "d2k_contract_file.h"
#include "dns_journal.inc"
#include "ct_proc.h"
#ifdef D2K_TRUSTED_DOH
#include "d2k_dns_capture.h"
#include "d2k_provider_ips.h"
static d2k_provider_ips provider_ips;
static const char *provider_ips_path;
#endif
#include "../synthesis/provider.h"
#include "../synthesis/application_search.h"
#include "../synthesis/application_history.h"
#include "d2k_arm.h"
#include "d2k_diagnostics.h"
#include "../runtime/d2k_diagnostics_files.h"
#include "d2k_httpsprobe.h"
#include "d2k_httpdeliver.h"
#include "d2k_httpsearch.h"
#include "d2k_plantlv.h"
#include "d2k_groups.h"
#include <netinet/in.h>
#include <sys/socket.h>
#include "d2k_link.h"
#ifdef D2K_TCP16_NET
#include "tcp16_net.h"
#endif
#include <arpa/inet.h>

/* Переходник к перенесённому измерителю (detect/bridge.c). Объявлен здесь, а
 * не в заголовке ядра: ядро о detect/ не знает и знать не должно — связь
 * односторонняя, её ставит тот, кто собирает бинарник. */
/* Просит перенесённый измеритель бросить всё, что он сейчас меряет. Нужен на
 * остановке: без него выход ждал окончания замера — до десятков минут. */
void d2k_detect_stop_all(void);
static int synthesis_session_feedback(void *ctx,const d2k_synthesis_feedback *event,
    d2k_verification_status outcome)
{
    return d2k_tls_path_session_disposition(ctx,event->generation,event->program,outcome);
}
static void synthesis_session_release(void *ctx) {d2k_tls_path_session_free(ctx);}
static const char *synthesis_catalog_path;
typedef struct {d2k_application_search *search;FILE *archive;int reported_probes;} application_search_owner;
static int application_search_feedback(void *ctx,const d2k_synthesis_feedback *event,
    d2k_verification_status outcome) {
    application_search_owner *owner=ctx;
    return owner?d2k_application_search_feedback(owner->search,event,outcome):-1;
}
static void application_search_release(void *ctx) {
    application_search_owner *owner=ctx;if(!owner)return;
    d2k_application_search_free(owner->search);
    if(owner->archive)fclose(owner->archive);
    free(owner);
}
static int application_history_offer(void *ctx,FILE *file) {
    return d2k_application_search_history(ctx,file);
}
static d2k_syn_status application_search_provider(const d2k_application_request *request,
    const d2k_tls_stream *stream,const d2k_experiment *experiment,uint64_t generation,d2k_vres *out) {
    memset(out,0,sizeof *out);out->verdict=D2K_V_INCONCLUSIVE;out->owns_search=1;
    if(request->record_only && d2k_detect_stopped(experiment->cancel)) {
        snprintf(out->reason,sizeof out->reason,"application synthesis cancelled before IO");
        return D2K_SYN_ERROR;
    }
    uint64_t old_generation=0;
    application_search_owner *old=d2k_sched_synthesis_take(application_search_release,&old_generation);
    application_search_owner *owner=NULL;
    char *path=NULL;
    if(old) {
        if(!old_generation || !d2k_application_search_matches(old->search,request,
            experiment,old_generation,stream->read_timeout_ms,stream->trigger->len) ||
            !d2k_application_search_matches_form(old->search,
                request->record_only?stream->trigger:NULL)) {
            application_search_release(old);
        } else {
            generation=old_generation;owner=old;goto resume;
        }
    }
    owner=calloc(1,sizeof *owner);
    if(!owner || !synthesis_catalog_path)goto fail;
    size_t length=strlen(synthesis_catalog_path);
    static const char suffix[]=".application-XXXXXX";
    if(length>SIZE_MAX-sizeof suffix)goto fail;
    path=malloc(length+sizeof suffix);if(!path)goto fail;
    memcpy(path,synthesis_catalog_path,length);memcpy(path+length,suffix,sizeof suffix);
    /* Временная копия каталога нужна только как дескриптор: путь снимаем
       сразу. Иначе после остановки службы в /opt/d2k/state остаются
       catalog.json.application-XXXXXX (поле 30.11.2026: 254 файла, 2.6 МБ).
       Данные не теряются — файл живёт, пока открыт fd, и исчезает с него. */
    int fd=mkstemp(path);
    if(fd>=0)unlink(path);
    free(path);path=NULL;
    if(fd<0)goto fail;
    owner->archive=fdopen(fd,"w+b");
    if(!owner->archive){close(fd);goto fail;}
    owner->search=request->record_only?
        d2k_application_search_new_form(request,experiment,generation,
            stream->read_timeout_ms,stream->trigger,owner->archive):
        d2k_application_search_new(request,experiment,generation,
            stream->read_timeout_ms,stream->trigger->len,owner->archive);
    if(!owner->search)goto fail;
    d2k_inference_control history_control={0};
    if(experiment->cancel) {
        history_control.cancelled=experiment->cancel->fn;
        history_control.context=experiment->cancel->ctx;
    }
    if(d2k_application_history_scan(synthesis_catalog_path,application_history_offer,
        owner->search,&history_control,NULL)<0)goto fail;
resume:;
    d2k_syn_status status=d2k_application_search_next(owner->search,out);
    if(request->record_only && status==D2K_SYN_CANDIDATE &&
       !strstr(out->program,"\nrecord-boundary ")) {
        /* This invocation asks one protocol-framing question after a proven
           response cut. Other successful partitions belong to their owner. */
        status=D2K_SYN_CLOSED;
        out->program_len=0;out->program[0]=0;out->synthesis_generation=0;
    }
    int total=out->probes;
    out->probes=total>=owner->reported_probes?total-owner->reported_probes:0;
    if(total>owner->reported_probes)owner->reported_probes=total;
    if(status!=D2K_SYN_CANDIDATE ||
       !d2k_sched_synthesis_retain(generation,owner,application_search_release,application_search_feedback))
        application_search_release(owner);
    return status;
fail:
    free(path);application_search_release(owner);
    if(request->record_only) {
        if(d2k_detect_stopped(experiment->cancel)) {
            snprintf(out->reason,sizeof out->reason,"application synthesis cancelled before IO");
            return D2K_SYN_ERROR;
        }
        /* Only the new search/archive was being prepared. No trial ran. */
        snprintf(out->reason,sizeof out->reason,"cannot prepare owned TLS record trial");
        return D2K_SYN_CLOSED;
    }
    snprintf(out->reason,sizeof out->reason,"cannot create owned DoH application search/archive");
    return D2K_SYN_ERROR;
}
static int application_stop(void *ctx) {
    return ctx && *(const volatile sig_atomic_t *)ctx;
}
static int application_synthesis_dispatch(const d2k_application_request *request,size_t wire,
    int timeout,uint32_t mark,const volatile sig_atomic_t *stop,d2k_vres *out) {
    uint64_t generation=0;
    d2k_trigger *trigger=calloc(1,sizeof *trigger);
    d2k_detect_stop cancel={application_stop,(void *)stop};
    d2k_experiment network={.family=request->family,.port=request->port,
        .mark=mark,.connect_ms=timeout,.offer_ts=1,.cancel=&cancel};
    if(!trigger || d2k_t13_random((uint8_t *)&generation,sizeof generation) || !generation ||
       inet_pton(request->family==6?AF_INET6:AF_INET,request->ip,network.ip)!=1) {
        free(trigger);memset(out,0,sizeof *out);out->verdict=D2K_V_INCONCLUSIVE;out->owns_search=1;
        snprintf(out->reason,sizeof out->reason,"cannot create owned application synthesis context");return 1;
    }
    trigger->len=wire;size_t whole=wire;
    d2k_tls_stream stream={trigger,&whole,1,timeout,1};
    d2k_syn_status status=application_search_provider(request,&stream,&network,generation,out);
    free(trigger);
    return status!=D2K_SYN_CLOSED;
}
static int record_synthesis_dispatch(const d2k_application_request *request,d2k_hello hello,
    int timeout,uint32_t mark,const volatile sig_atomic_t *stop,d2k_vres *out) {
    d2k_detect_stop cancel={application_stop,(void *)stop};
    d2k_experiment network={.family=request->family,.port=request->port,
        .mark=mark,.connect_ms=timeout,.offer_ts=1,.cancel=&cancel};
    uint64_t generation=0;
    d2k_trigger *trigger=calloc(1,sizeof *trigger);
    if(!trigger || !hello.bytes || hello.len<10 || hello.len>sizeof trigger->payload ||
       d2k_t13_random((uint8_t *)&generation,sizeof generation) || !generation ||
       inet_pton(request->family==6?AF_INET6:AF_INET,request->ip,network.ip)!=1) {
        free(trigger);memset(out,0,sizeof *out);out->verdict=D2K_V_INCONCLUSIVE;
        out->owns_search=1;
        snprintf(out->reason,sizeof out->reason,"неподдержанная форма позднего TLS-опыта");
        return 0;
    }
    trigger->len=hello.len;memcpy(trigger->payload,hello.bytes,hello.len);
    size_t whole=trigger->len;
    d2k_tls_stream stream={trigger,&whole,1,timeout,1};
    d2k_syn_status status=application_search_provider(request,&stream,&network,generation,out);
    free(trigger);return status!=D2K_SYN_CLOSED;
}
static int synthesis_response_control(d2k_tls_path_session *session,
    const d2k_application_request *request,const d2k_experiment *experiment)
{
    const d2k_application_control *c=&request->control;unsigned epoch=0;
    for(size_t i=0;i<sizeof c->epoch;i++)epoch|=c->epoch[i];
    if(!session || !experiment->offer_ts || !epoch || !c->incarnation || !c->bytes ||
       !c->low_port || !c->high_port || c->transport!=6 ||
       (c->family!=4 && c->family!=6) || c->family!=request->family ||
       c->family!=experiment->family || !memchr(c->name,0,sizeof c->name) ||
       !c->name[0] || !strcmp(c->name,request->target))return 0;
    for(const unsigned char *p=(const unsigned char *)c->name;*p;p++)
        if(!((*p>='a' && *p<='z') || (*p>='A' && *p<='Z') ||
             (*p>='0' && *p<='9') || *p=='.' || *p=='-'))return 0;
    uint8_t *bytes=malloc(D2K_TRIGGER_MAX);if(!bytes)return -1;
    size_t length=0;
    if(d2k_hello_from_profile((d2k_shape)request->shape,c->name,bytes,D2K_TRIGGER_MAX,&length)) {
        free(bytes);return -1;
    }
    size_t segment=d2k_raw_segment_max();if(segment>length)segment=length;
    int added=d2k_tls_path_session_add_prefix(session,bytes,length,segment,0);
    free(bytes);return added;
}
static d2k_syn_status synthesis_session_provider(const d2k_tls_stream *stream,
    const d2k_experiment *experiment,uint64_t generation,d2k_vres *out)
{
    d2k_application_request request;
    int requested=d2k_sched_application_request(&request)==1;
    if(requested && !request.ech &&
       !request.by_addr && request.transport==6 &&
       (request.shape==D2K_SHAPE_MODERN || (request.shape==D2K_SHAPE_LEGACY && !request.doh)) &&
       request.resource[0]=='/' && memchr(request.resource,0,sizeof request.resource))
        return application_search_provider(&request,stream,experiment,generation,out);
    int response_mode=requested && !request.ech && !request.by_addr && request.transport==6 &&
        (request.shape==D2K_SHAPE_MODERN || request.shape==D2K_SHAPE_LEGACY) && !request.resource[0];
    size_t whole=stream->trigger->len;
    d2k_tls_stream response_stream=*stream;
    d2k_experiment response_experiment=*experiment;
    if(response_mode) {
        response_stream.chunk_bytes=&whole;response_stream.chunks=1;
        response_experiment.tls_input=stream->trigger->payload;
        response_experiment.tls_input_length=whole;
        stream=&response_stream;experiment=&response_experiment;
    }
    uint64_t previous_generation=0;
    int previous_probes=0;
    d2k_tls_path_session *session=d2k_sched_synthesis_take(synthesis_session_release,&previous_generation);
    if(session && (!d2k_tls_path_session_resumable(session) ||
                   !d2k_tls_path_session_matches(session,stream,experiment))) {
        d2k_tls_path_session_free(session);session=NULL;
    }
    if(session) {generation=previous_generation;previous_probes=d2k_tls_path_session_probes(session);}
    else session=response_mode?d2k_tls_path_session_new_response(stream,experiment,generation):
        d2k_tls_path_session_new(stream,experiment,generation);

    d2k_syn_status status=d2k_tls_path_session_next(session,out);
    if(!session)return status;
    if(response_mode && status==D2K_SYN_CLOSED) {
        int added=synthesis_response_control(session,&request,experiment);
        if(added>0)status=d2k_tls_path_session_next(session,out);
        else if(added<0) {
            status=D2K_SYN_ERROR;
            if(out) {
                out->program[0]=0;out->program_len=0;
                snprintf(out->reason,sizeof out->reason,"не удалось построить вопрос из наблюдения прямого TLS-потока");
            }
        }
    }
    if(out)out->probes=out->probes>=previous_probes?out->probes-previous_probes:0;
    if((status!=D2K_SYN_CANDIDATE && status!=D2K_SYN_DIRECT_RESPONSE) ||
       !d2k_sched_synthesis_retain(generation,session,synthesis_session_release,synthesis_session_feedback))
        d2k_tls_path_session_free(session);
    return status;
}
/* Opt-in for the working controller: a named HTTPS request with an observed
 * resource uses application synthesis. With no observed resource, the existing
 * response synthesis asks about TLS and leaves full application verification
 * to the scheduler. Other protocols keep their current controller. */
static d2k_syn_status synthesis_https_provider(const d2k_tls_stream *stream,
    const d2k_experiment *experiment,uint64_t generation,d2k_vres *out)
{
    d2k_application_request request;
    if(d2k_sched_application_request(&request)!=1 || request.doh || request.ech ||
       request.by_addr || !request.target[0] ||
       !memchr(request.target,0,sizeof request.target) || request.transport!=6 ||
       (request.shape!=D2K_SHAPE_MODERN && request.shape!=D2K_SHAPE_LEGACY) ||
       (request.resource[0] && request.resource[0]!='/') ||
       !memchr(request.resource,0,sizeof request.resource)) {
        memset(out,0,sizeof *out);out->verdict=D2K_V_INCONCLUSIVE;out->owns_search=1;
        snprintf(out->reason,sizeof out->reason,"экспериментальный синтез HTTPS не применим к контексту");
        return D2K_SYN_CLOSED;
    }
    d2k_syn_status status=synthesis_session_provider(stream,experiment,generation,out);
    if(status==D2K_SYN_ERROR) {
        out->program_len=0;out->program[0]=0;out->synthesis_generation=0;
        return D2K_SYN_CLOSED;
    }
    return status;
}
/* Потолок сегмента отправителя замера (detect/raw.c): ставится по пределу
 * датапата вместе с d2k_sched_set_send_cap, чтобы замер и план шли одними
 * сегментами (поле 22.10.2026, issue #5/#7). */
void d2k_raw_set_segment_max(unsigned seg);

d2k_vres d2k_detect_sched_tcp(const char *ip, uint16_t port,
                              d2k_hello trigger, d2k_hello control,
                              uint32_t mark, int repeats,
                              uint32_t gap_us, uint32_t wait_ms,
                              const volatile sig_atomic_t *stop,
                              const d2k_sched_tcp_extra *extra);
/* Только базовый вопрос того же измерителя (задача 32): им планировщик
 * подтверждает блокировку на рукопожатии, прежде чем пробовать свои планы. */
d2k_vres d2k_detect_sched_tcp_base(const char *ip, uint16_t port,
                                   d2k_hello trigger, d2k_hello control,
                                   uint32_t mark, int repeats,
                                   uint32_t gap_us, uint32_t wait_ms,
                                   const volatile sig_atomic_t *stop,
                                   const d2k_sched_tcp_extra *extra);
/* Нейтральный байт перепроверки мёртвого адреса (задача 54). */
int d2k_detect_sched_tcp_ack(const char *ip, uint16_t port, uint32_t mark,
                             const volatile sig_atomic_t *stop, int *probes, int pair_allowed);

/* Период тика. Унаследован с Go-стороны (controller.go: time.NewTicker(3 *
   time.Second)) и там же обоснован: счётчики ядра опрашиваются по часам, а не
   по событиям. Выдумывать здесь другое число запрещено правилом «числа только
   из замера или наследования». */
#define TICK_MS 3000

/* Как часто сохранять каталог. Реже тика: запись на флеш роутера — дорогая
   операция, а знание между сохранениями не теряется (оно в памяти), теряется
   только при падении. Минута — тот же порядок, что у Go-стороны. */
#define SAVE_EVERY_MS 60000

/* Как часто говорить, что видно. Строка идёт в журнал на флеше: раз в 15 с
   это ~6000 строк в сутки (поле 06.10), а счётчики накопительные — пятнадцати
   минут хватает понять, видит ли служба трафик. Живой вид — в панели. */
#define REPORT_EVERY_MS (15 * 60 * 1000)

/* Как часто обновлять вид для панели. Две секунды: человек, открывший панель,
   ждёт, что идущий поиск на ней виден, а не появится через минуту. Файл
   маленький и лежит на tmpfs-подобном разделе состояния. */
#define LIVE_EVERY_MS 2000

static volatile sig_atomic_t stop_asked;
static volatile sig_atomic_t stop_sender;
static void on_signal(int sig, siginfo_t *info, void *context) {
    (void)context;
    stop_sender = info && info->si_code <= 0 ? info->si_pid : 0;
    stop_asked = sig;
}
typedef struct {
    int output,openwrt;
    volatile sig_atomic_t halt;
    dns_journal_cursor cursor;
} dns_journal_reader;
/* Neither platform guarantees a timeout utility. Bound this child even if the
 * logging service accepts its connection and then stops responding. */
static int journal_text_snapshot(int openwrt,int tail,dns_journal_cursor *next,dns_journal_hits *hits) {
    int output[2];
    if(pipe(output) < 0)return -1;
    pid_t child=fork();
    if(child==0) {
        close(output[0]);
        if(dup2(output[1],STDOUT_FILENO)<0)_exit(127);
        if(output[1]!=STDOUT_FILENO)close(output[1]);
        int quiet=open("/dev/null",O_WRONLY);
        if(quiet<0 || dup2(quiet,STDERR_FILENO)<0)_exit(127);
        if(quiet!=STDERR_FILENO)close(quiet);
        alarm(20);
        if(!openwrt)execl("/bin/ndmc","ndmc","-c",tail ? "show log 32" : "show log",(char *)NULL);
        else if(tail)execl("/sbin/logread","logread","-l","32",(char *)NULL);
        else execl("/sbin/logread","logread",(char *)NULL);
        _exit(127);
    }
    close(output[1]);
    if(child<0){close(output[0]);return -1;}
    FILE *f=fdopen(output[0],"r");
    int rc=-1,status;
    if(f){rc=journal_scan_text(f,openwrt,next,hits);fclose(f);}
    else close(output[0]);
    pid_t waited;
    do {waited=waitpid(child,&status,0);} while(waited<0 && errno==EINTR);
    return waited==child && WIFEXITED(status) && !WEXITSTATUS(status) ? rc : -1;
}

static int journal_cli_poll(int openwrt,dns_journal_cursor *next,dns_journal_hits *hits) {
    /* Both readers return the oldest record first. A missing anchor means
     * the tail rolled over. Older firmware may also reject the line count. */
    dns_journal_cursor previous=*next;
    int rc=journal_text_snapshot(openwrt,1,next,hits);
    if(!rc || (openwrt && rc<0))return rc;
    *next=previous;
    hits->count=0;
    return journal_text_snapshot(openwrt,0,next,hits)<0 ? -1 : 0;
}

static void *dns_journal_run(void *context) {
    dns_journal_reader *reader=context;
    int unavailable=0;
    while(!reader->halt) {
        dns_journal_cursor next=reader->cursor;
        dns_journal_hits hits={0};
        int failed=journal_cli_poll(reader->openwrt,&next,&hits)!=0;
        if(failed!=unavailable) {
            if(failed)fprintf(stderr,"d2kc: DNS journal temporarily unavailable\n");
            else fprintf(stderr,"d2kc: DNS journal using %s\n",reader->openwrt?"logread":"ndmc");
            unavailable=failed;
        }
        if(!failed) {
            reader->cursor=next;
            for(size_t i=0;i<hits.count;i++)
                if(write(reader->output,hits.names[i],sizeof hits.names[i])!=
                   (ssize_t)sizeof hits.names[i])break;
        }
        for(int i=0;i<50 && !reader->halt;i++) {
            struct timespec pause={0,100000000L};
            while(nanosleep(&pause,&pause)<0 && errno==EINTR && !reader->halt){}
        }
    }
    return NULL;
}

static int64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
#if defined(__linux__) && defined(D2K_DNS_PILOT) && defined(D2K_TRUSTED_DOH)
#define D2K_RETRY_RUNTIME
#include "syn_retry.h"
#endif
static char meta_names[D2K_META_RECENT_NAMES][D2K_META_NAME_MAX+1];
static unsigned meta_app_seen;
static int meta_dirty=1;

static int meta_media(const char *s) {
    size_t n=strcspn(s,".-");
    return (n==8&&!strncmp(s,"scontent",8)) || (n==5&&!strncmp(s,"video",5)) ||
           (n==6&&!strncmp(s,"static",6));
}

static void observe_meta_name(const char *name) {
    size_t len=strlen(name);
    if(len>D2K_META_NAME_MAX)return;
    char lower[D2K_META_NAME_MAX+1];
    for(size_t i=0;i<=len;i++){
        char c=name[i];
        lower[i]=(c>='A'&&c<='Z')?(char)(c-'A'+'a'):c;
    }
    if(!d2k_meta_observed_name(lower) || d2k_meta_builtin_name(lower))return;
    int app=d2k_meta_app_slot(lower);
    if(app>=0){
        unsigned bit=1u<<app;
        if(!(meta_app_seen&bit)){meta_app_seen|=bit;meta_dirty=1;}
        return;
    }
    for(size_t i=0;i<D2K_META_RECENT_NAMES;i++)
        if(!strcmp(meta_names[i],lower))return;
    size_t last=D2K_META_RECENT_NAMES-1;
    if(meta_media(lower)){
        unsigned count=0;
        for(size_t i=0;i<=last;i++)
            if(meta_media(meta_names[i]) && ++count==4){last=i;break;}
    }
    memmove(meta_names+1,meta_names,last*sizeof meta_names[0]);
    memcpy(meta_names[0],lower,len+1);
    meta_dirty=1;
}

static int publish_meta_names(const char *livepath) {
    char path[D2K_CATALOG_PATH_MAX+32],tmp[sizeof path+8];
    int n=snprintf(path,sizeof path,"%s.meta-hosts",livepath);
    if(n<0||(size_t)n>=sizeof path)return -1;
    snprintf(tmp,sizeof tmp,"%s.XXXXXX",path);
    int fd=mkstemp(tmp);
    if(fd<0)return -1;
    FILE *out=fdopen(fd,"w");
    if(!out){close(fd);unlink(tmp);return -1;}
    int failed=0;
    for(size_t i=0;i<D2K_META_APP_NAMES;i++){
        if((meta_app_seen&(1u<<i))&&fprintf(out,"%s\n",d2k_instagram_app_hosts[i])<0){
            failed=1;
            break;
        }
    }
    for(size_t i=0;!failed && i<D2K_META_RECENT_NAMES && meta_names[i][0];i++)
        if(fprintf(out,"%s\n",meta_names[i])<0){failed=1;break;}
    if(fclose(out))failed=1;
    if(failed||rename(tmp,path)){unlink(tmp);return -1;}
    meta_dirty=0;
    return 0;
}

#ifdef D2K_TRUSTED_DOH
typedef struct {
    d2k_sched *sched;
#ifdef D2K_DNS_PILOT
    d2k_dns_runtime *runtime;
#endif
} dns_observer;
static void observe_dns_answer(void *context,const d2k_dns_answer *answer) {
    dns_observer *o=context;
    int64_t now=now_ms();
    d2k_sched_dns_observe_answer(o->sched,answer,now);
#ifdef D2K_DNS_PILOT
    d2k_dns_runtime_native(o->runtime,answer,now);
#endif
    if(provider_ips_path)(void)d2k_provider_ips_observe(&provider_ips,answer,(uint64_t)time(NULL));
}
static void observe_dns_question(void *context,const char *name,uint16_t type) {
    d2k_sched_dns_observe_question(((dns_observer *)context)->sched,name,type,now_ms());
    if(type==1 || type==28)observe_meta_name(name);
}
#endif

/* Атомарное сохранение: временный файл рядом, затем rename. Рядом, а не в
   /tmp — rename между файловыми системами не работает, а /opt и /tmp на
   роутере разные (tmpfs). */
static int save_atomic(const d2k_catalog *cat, const char *path,
                       char *err, size_t errcap) {
    return d2k_catalog_save_atomic(cat, path, err, errcap);
}

/* Печать планировщика. Со временем по стенным часам, а не монотонным: строку
   читает человек, и ему нужно сопоставить её с тем, что он делал. */
/* ПАМЯТЬ КОНТРОЛЛЕРА — В ТОЙ ЖЕ СВОДКЕ (задача 60). Поле 14.10.2026, Netis N6
   (mipsel, OpenWrt 25.12.5): d2kc 10,6 МБ сразу после перезапуска и 29,1 МБ
   через 1 д 9 ч, а датапат и туннель стояли на месте. Свою память d2kc не
   называл, и отличить заполнение ограниченных кэшей от утечки было не по
   чему. Теперь сводка несёт RSS, его пик, объём данных и число потоков, а
   рядом — размер каталога: рост памяти вместе с каталогом и без него —
   разные истории. Вне Linux /proc нет — память не печатается. */
static void self_mem(long *rss, long *hwm, long *data, long *thr) {
    *rss = *hwm = *data = *thr = -1;
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) { return; }
    char l[128];
    while (fgets(l, sizeof l, f)) {
        if (!strncmp(l, "VmRSS:", 6)) { *rss = strtol(l + 6, NULL, 10); }
        else if (!strncmp(l, "VmHWM:", 6)) { *hwm = strtol(l + 6, NULL, 10); }
        else if (!strncmp(l, "VmData:", 7)) { *data = strtol(l + 7, NULL, 10); }
        else if (!strncmp(l, "Threads:", 8)) { *thr = strtol(l + 8, NULL, 10); }
    }
    fclose(f);
}

static void sched_say(void *ctx, const char *line) {
    (void)ctx;
    time_t now = time(NULL);
    struct tm tmv;
    localtime_r(&now, &tmv);
    printf("%02d:%02d:%02d %s\n", tmv.tm_hour, tmv.tm_min, tmv.tm_sec, line);
    fflush(stdout);
}

/* --- открытый HTTP: вставка провайдера → HTTPS имени (задача 51) -------- */

/* Поиск обхода самого HTTP (шаг 4): имена, у которых HTTPS нет. */
static d2k_httpsearch *g_hs;
static d2k_httpdeliver *g_hd;
static d2k_hs_runner *g_hr;
static int g_link_fd = -1;
static uint32_t g_probe_mark;
static const char *g_http_plans;

static void http_search_portal(const char *host, uint8_t family, const uint8_t *addr,
                               d2k_https_state st, int64_t now) {
    /* Только класс 3 — портал проходит как есть, HTTPS у имени нет. */
    if (!g_hs || !family || st == D2K_HTTPS_UNKNOWN || st == D2K_HTTPS_PROBING ||
        d2k_https_upgrade(st)) { return; }
    d2k_httpsearch_portal(g_hs, host, family, addr, now);
}

static int hs_open_port(void *ctx, uint8_t family, int *fd_out, uint16_t *sport_be) {
    (void)ctx;
    int fd = socket(family == 6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { return -1; }
#ifdef SO_MARK
    /* Метка зондов: через очередь, к потоку достаётся только пробный план
       его порта, нового обнаружения он не рождает. */
    if (g_probe_mark &&
        setsockopt(fd, SOL_SOCKET, SO_MARK, &g_probe_mark, sizeof g_probe_mark) != 0) {
        close(fd);
        return -1;
    }
#endif
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof ss);
    socklen_t sl;
    if (family == 6) {
        ((struct sockaddr_in6 *)&ss)->sin6_family = AF_INET6;
        sl = sizeof(struct sockaddr_in6);
    } else {
        ((struct sockaddr_in *)&ss)->sin_family = AF_INET;
        sl = sizeof(struct sockaddr_in);
    }
    if (bind(fd, (struct sockaddr *)&ss, sl) != 0 ||
        getsockname(fd, (struct sockaddr *)&ss, &sl) != 0) {
        close(fd);
        return -1;
    }
    *sport_be = family == 6 ? ((struct sockaddr_in6 *)&ss)->sin6_port
                            : ((struct sockaddr_in *)&ss)->sin_port;
    *fd_out = fd;
    return 0;
}

static void hs_close_port(void *ctx, int fd) { (void)ctx; close(fd); }

static int hs_hex(const char *text, char *hex, size_t cap) {
    char err[200];
    if (d2k_plan_text_to_hex(text, hex, cap, err, sizeof err) != 0) {
        fprintf(stderr, "d2kc: план HTTP не собрался: %s\n", err);
        return -1;
    }
    return 0;
}

static int hs_set_probe(void *ctx, const char *host, uint8_t family, uint16_t sport_be,
                        const char *text, const uint8_t trial[16]) {
    (void)ctx;
    static char hex[8192];
    char err[200];
    if (hs_hex(text, hex, sizeof hex) != 0) { return -1; }
    if (d2k_link_set_name_probe_trial(g_link_fd, host, 6, hex, D2K_LINK_SHAPE_HTTP, sport_be,
                                      family, trial, err, sizeof err) != 0) {
        fprintf(stderr, "d2kc: %s\n", err);
        return -1;
    }
    return 0;
}

static int hs_del_probe(void *ctx, const char *host, uint8_t family, uint16_t sport_be) {
    (void)ctx;
    char err[200];
    if (d2k_link_del_name_probe_family(g_link_fd, host, 6, D2K_LINK_SHAPE_HTTP, sport_be,
                                       family, err, sizeof err) != 0) {
        fprintf(stderr, "d2kc: %s\n", err);
        return -1;
    }
    return 0;
}

static int hs_set_plan(void *ctx, const char *host, uint8_t family, const char *text, const uint8_t token[16]) {
    (void)ctx;
    static char hex[8192];
    char err[200];
    if (hs_hex(text, hex, sizeof hex) != 0) { return -1; }
    if (d2k_link_set_name_bound(g_link_fd, host, 6, hex, D2K_LINK_SHAPE_HTTP, family, token,
                                 err, sizeof err) != 0) {
        fprintf(stderr, "d2kc: %s\n", err);
        return -1;
    }
    return 0;
}

static int hs_del_plan(void *ctx, const char *host, uint8_t family, const d2k_binding_context *binding) {
    (void)ctx;
    if(!binding || binding->family!=family || !d2k_binding_known(binding))return -1;
    char err[200];
    if (d2k_link_del_name_bound(g_link_fd, host, 6, binding,
                                 err, sizeof err) != 0) {
        fprintf(stderr, "d2kc: %s\n", err);
        return -1;
    }
    return 0;
}

static int hs_start(void *ctx, const d2k_hs_job *job) {
    (void)ctx;
    return d2k_hs_runner_start(g_hr, job);
}

static void hs_say(void *ctx, const char *line);
static void hs_changed(void *ctx) {
    (void)ctx;
    char err[300];
    if (g_hs && g_http_plans &&
        d2k_httpsearch_save(g_hs, g_http_plans, (int64_t)time(NULL), err, sizeof err) != 0) {
        fprintf(stderr, "d2kc: планы HTTP не сохранены: %s\n", err);
    }
}

/* Датапат узнал вставку провайдера. Проверить HTTPS имени на том же адресе;
   подтверждённое, но забытое датапатом — повторить. */
static void http_portal(d2k_httpsprobe *hp, int fd, const d2k_ev *ev, int64_t now) {
    char line[512];
    uint32_t ttl = 0;
    int rc = d2k_httpsprobe_portal(hp, ev->name, ev->family, ev->high_ip, ev->code == 1,
                                   now, &ttl);
    if (rc == 0) {
        http_search_portal(ev->name, ev->family, ev->high_ip,
                           d2k_httpsprobe_state(hp, ev->name, now), now);
    }
    if (rc == 1) {
        snprintf(line, sizeof line, "HTTP %.255s: %s — проверяю HTTPS имени", ev->name,
                 ev->kind == D2K_EV_HTTP_RESPONSE ? "ответ перенаправляет на известный портал блокировки"
                                                : "провайдер подменяет ответ порталом блокировки");
        sched_say(NULL, line);
    } else if (rc == 2) {
        char err[200];
        if (d2k_link_set_https(fd, ev->name, ttl, err, sizeof err) != 0) {
            fprintf(stderr, "d2kc: %s\n", err);
        }
    }
}

static void http_push(int fd, const char *host, uint32_t ttl) {
    char err[200];
    if (d2k_link_set_https(fd, host, ttl, err, sizeof err) != 0) {
        fprintf(stderr, "d2kc: %s\n", err);
    }
}

static void http_save(d2k_httpsprobe *hp, const char *path, int64_t now) {
    char err[300];
    if (path && d2k_httpsprobe_save(hp, path, now, (int64_t)time(NULL), err, sizeof err) != 0) {
        fprintf(stderr, "d2kc: кэш HTTPS не сохранён: %s\n", err);
    }
}

static void http_probe_done(d2k_httpsprobe *hp, int fd, int64_t now, const char *cache_path) {
    d2k_httpsprobe_result r[8];
    size_t n, total = 0;
    while ((n = d2k_httpsprobe_done(hp, now, r, sizeof r / sizeof r[0])) > 0) {
        total += n;
        for (size_t i = 0; i < n; i++) {
            char line[1200];
            int up = d2k_https_upgrade(r[i].state);
            snprintf(line, sizeof line, "HTTP %.255s: %s (%.255s) — %s", r[i].host,
                     r[i].state == D2K_HTTPS_SERVED ? "TLS к 443 прошёл, имя в листе сертификата" :
                     r[i].state == D2K_HTTPS_TLS_BLOCKED ? "443 принимает, TLS срезан на линии" :
                     r[i].state == D2K_HTTPS_CLOSED ? "HTTPS у источника нет (443 закрыт)" :
                     r[i].state == D2K_HTTPS_OTHER_NAME ? "на 443 сертификат другого имени" :
                                                          "HTTPS не решён",
                     r[i].why,
                     up ? "вставку провайдера датапат заменит на 307 → https"
                        : "вставка провайдера идёт клиенту как есть: перевод на https "
                          "был бы тупиком");
            sched_say(NULL, line);
            if (up) { http_push(fd, r[i].host, r[i].ttl_s); }
            else { http_search_portal(r[i].host, r[i].family, r[i].addr, r[i].state, now); }
        }
    }
    if (total) { http_save(hp, cache_path, now); }
    static uint64_t lost_told;
    uint64_t lost = d2k_httpsprobe_lost(hp);
    if (lost != lost_told) {
        fprintf(stderr, "d2kc: ответов зонда HTTPS потеряно %llu (имена перепроверятся)\n",
                (unsigned long long)lost);
        lost_told = lost;
    }
}

static void hs_say(void *ctx, const char *line) { (void)ctx; sched_say(NULL, line); }

/* ПОРЧА ПРИМАНКИ, ИЗМЕРЕННАЯ НА ЭТОЙ ЛИНИИ: признаки порчи, на которой
   держатся подтверждённые TLS-планы коробок каталога (успехи > 0), —
   самые успешные первыми. Каждая — вопрос к HTTP-коробке той же линии
   вместо заготовки; tcpts/ipidzero HTTP-исполнитель не повторит, они
   отбрасываются (d2k_httpsearch_measured_poison). */
typedef struct { int succ; char spec[64]; } poison_seen;
static int poison_cmp(const void *a, const void *b) {
    return ((const poison_seen *)b)->succ - ((const poison_seen *)a)->succ;
}
static void hs_measured_poisons(d2k_httpsearch *hs, const d2k_catalog *cat) {
    poison_seen v[64];
    size_t n = 0;
    for (size_t b = 0; b < cat->n_boxes; b++) {
        const d2k_cat_box *box = &cat->boxes[b];
        for (size_t k = 0; k < box->n_plans && n < 64; k++) {
            const d2k_cat_plan *pl = &box->plans[k];
            if (!pl->text || pl->successes <= 0 || !pl->enabled ||
                !strstr(pl->text, "\nproto tcp tls\n")) { continue; }
            char specs[8][64];
            size_t m = d2k_hs_plan_poisons(pl->text, specs, 8);
            for (size_t i = 0; i < m && n < 64; i++) {
                snprintf(v[n].spec, sizeof v[n].spec, "%.63s", specs[i]);
                v[n].succ = pl->successes;
                n++;
            }
        }
    }
    qsort(v, n, sizeof v[0], poison_cmp);
    size_t taken = 0;
    for (size_t i = 0; i < n; i++) {
        if (d2k_httpsearch_measured_poison(hs, v[i].spec) == 0) { taken++; }
    }
    if (taken) { printf("d2kc: HTTP: измеренной порчи приманки с этой линии — %zu\n", taken); }
}

static void usage(void) {
    fprintf(stderr,
        "использование: d2kc --control <сокет> [--catalog <файл>] [--mark 0x2e] [--measure-mark 0x2f]\n"
        "  --control  управляющий сокет датапата (обязателен)\n"
        "  --catalog  где держать знание (умолчание /opt/d2k/catalog.json)\n"
        "  --live     куда писать вид для панели (умолчание — рядом с каталогом)\n"
        "  --log      куда писать журнал (умолчание — стандартный вывод)\n"
        "  --https-cache  кэш HTTPS имён для вставки провайдера (умолчание — рядом с каталогом)\n"
        "  --mark     метка verifier-зондов; они идут через NFQUEUE (умолчание 0x2d)\n"
        "  --synthesis-only: disable all legacy searches and catalog plans (requires SHADOW+NEWCHAIN)\n"
        "  --synthesis-https: opt in to bounded HTTPS synthesis in the working controller\n"
        "  --synthesis-record: check TLS records only after a measured receive cutoff\n"
        "  --newchain-store PATH: opt-in working bindings from SHADOW (default disabled)\n"
        "  --shadow-queue ограниченная очередь TLS-подозрений для тени (умолчание — выключено)\n"
        "  --dns-upstreams снимок текущих DNS-апстримов; изменения подхватываются автоматически\n"
        "  --dns-addresses собственные наблюдения адресов апстримов, без смены TLS-имени\n"
        "  --dns-routes частный снимок разрешений для восстановления настроенных DNS\n"
        "  --measure-mark метка измерений; обычно обходит собственную NFQUEUE (по умолчанию --mark)\n");
}

/* КОНТРАКТ ПРИБОРА ПЕРЕЧИТЫВАЕТСЯ НА ХОДУ (ревью 02.12.2026): подпись
   обновляется без перезапуска службы, а истёкшая перестаёт действовать в ту
   же секунду. Решение «изменился ли файл» принимает d2k_contract_file_sync:
   по содержимому, а не по mtime+размеру — атомарная замена в ту же секунду
   при той же длине иначе оставляла в работе прежнюю подпись. */
static d2k_contract_cache contract_cache;
static void volume_contract_reload(d2k_sched *s, const char *path) {
    const char *text = "";
    int ev = d2k_contract_file_sync(path, &contract_cache, &text);
    if (ev == D2K_CONTRACT_SAME) return;
    (void)d2k_sched_contracts_set(s, text, (int64_t)time(NULL));
}

static int offline_self_check(void) {
    static const uint8_t want[32] = {0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
    uint8_t got[32]; d2k_sha256((const uint8_t *)"abc", 3, got);
    return D2K_CTL_PROTO_VERSION == D2K_RUNTIME_WIRE && memcmp(got, want, 32) == 0 ? 0 : -1;
}

/* Bounded optional observer. Its state never participates in search decisions. */
/* НАБЛЮДЕНИЕ ПОТОКОВ ПО CONNTRACK (этап 37): счётчики записи по кортежу.
   Только чтение: ctnetlink GET, запасной источник — /proc/net/nf_conntrack. */
#include "ct_snapshot.h"

static int g_ct_fd = -1;
static uint32_t g_ct_seq;

/* Hold ct_lock. Unlike a volume estimate, evidence for one socket cannot
   choose the largest counters among two zones or use a reverse tuple. */
static int ct_original_locked(const d2k_ct_tuple *tuple,d2k_ct_info *sample) {
    const ct_proc_row *match=NULL;
    unsigned link=ct_current->heads[ct_bucket(tuple)];
    while(link) {
        unsigned side=(link-1)%2;
        const ct_entry *entry=&ct_current->entries[(link-1)/2];
        link=entry->next[side];
        if(side || !ct_tuple_equal(&entry->row.side[0],tuple))continue;
        if(match)return 0;
        match=&entry->row;
    }
    if(match)ct_row_info(match,0,sample);
    return match!=NULL;
}

/* A packet for another client or port, or a reply already present before
   APPLIED, says nothing about this trial. Use the existing snapshot index.
   Two consecutive intervals distinguish sustained traffic from a single
   exchange. This remains transport evidence, not proof of audible media. */
static int ct_voice_progress(const d2k_ct_tuple *tuple, d2k_voice_progress *p) {
    if (tuple->proto != 17 || (tuple->family != 4 && tuple->family != 6)) return 0;
    d2k_ct_info sample = {0};
    int64_t stamp = 0;
    int found = 0;
    pthread_mutex_lock(&ct_lock);
    if (!ct_snapshot_fresh()) {
        p->known = p->moving = 0;
    } else if (ct_current->started_ms > p->sampled_ms) {
        stamp = ct_current->started_ms;
        found=ct_original_locked(tuple,&sample);
    }
    pthread_mutex_unlock(&ct_lock);
    if (!stamp) return 0;
    /* The voice class uses Opus over RTP. One packet covers at most
       120 ms (RFC 7587 §4.2). Count whole intervals only, since each
       snapshot can fall between packets. Sparse control traffic or DTX
       cannot establish continuous media. This is transport evidence. */
    const uint64_t opus_ms = 120;
    const int64_t elapsed = stamp - p->sampled_ms;
    const uint64_t min_packets = (uint64_t)elapsed / opus_ms;
    /* Exclude intervals averaging at most IP + UDP + fixed RTP headers. */
    uint64_t headers = (tuple->family == 6 ? 48 : 28) + 12;
    int moving = found && p->known && elapsed <= CT_MAX_AGE_MS &&
        sample.orig_pkts > p->tx_pkts && sample.reply_pkts > p->rx_pkts &&
        sample.orig_pkts - p->tx_pkts >= min_packets &&
        sample.reply_pkts - p->rx_pkts >= min_packets &&
        sample.orig_bytes > p->tx_bytes && sample.reply_bytes > p->rx_bytes &&
        (sample.orig_bytes - p->tx_bytes - 1) / headers >= sample.orig_pkts - p->tx_pkts &&
        (sample.reply_bytes - p->rx_bytes - 1) / headers >= sample.reply_pkts - p->rx_pkts;
    int sustained = moving && p->moving;
    *p = (d2k_voice_progress){.sampled_ms=stamp, .known=found, .moving=moving,
        .tx_pkts=sample.orig_pkts, .rx_pkts=sample.reply_pkts,
        .tx_bytes=sample.orig_bytes, .rx_bytes=sample.reply_bytes};
    return sustained;
}

static int ct_query_kernel(const d2k_ct_tuple *t,d2k_ct_info *out) {
    if(g_ct_fd<0)return -1;
    if(++g_ct_seq==0)g_ct_seq=1;
    return d2k_ct_query_info_fd(g_ct_fd,g_ct_seq,t,out);
}

static int ct_query_udp_snapshot(const d2k_ct_tuple *t,int64_t since,d2k_ct_info *out) {
    int rc=ct_query_kernel(t,out);
    if(rc>=0)return rc;
    /* A previous scan may contain a reply for the old owner of the port. */
    pthread_mutex_lock(&ct_lock);
    int found=ct_snapshot_fresh() && ct_current->started_ms>since && ct_original_locked(t,out);
    pthread_mutex_unlock(&ct_lock);
    return found?0:-1;
}

static int ct_query_live(const d2k_ct_tuple *t, d2k_ct_info *out) {
    int rc=ct_query_kernel(t,out);
    if (rc == 0 && out->counters_known) return 0;
    if (rc != 0 && rc != 2) memset(out, 0, sizeof *out);
    if (ct_snapshot_lookup(t, out)) return 0;
    /* 2 — запись есть, счётчиков нет (учёт conntrack выключен): это «данных
       нет» для наблюдения (counters_known = 0), а не «недоступно». */
    if (rc == 2) { out->counters_known = 0; return 0; }
    return rc == 0 ? 0 : rc == 1 ? 1 : -1;
}

/* Соседи по адресу (этап 38): одно перечисление conntrack семейства — только
   чтение. Сосед — запись того же транспорта к тому же адресу и порту
   сервера, кроме самого потока. Счётчики — за ВСЮ жизнь записи (этап 45):
   ответ виден когда-то за её жизнь, не «сейчас». Ответ засчитывается только
   доказанный: у UDP — хоть одна датаграмма оттуда; у TCP — байты сверх
   наибольших возможных заголовков (IPv4: 60 IP + 60 TCP); у IPv6 заголовки
   расширения не ограничены — данные байтами не доказываются. Иначе — «не
   доказан» (ACK с опциями и короткий ответ неразличимы), а не «ответа нет». */
typedef struct { const d2k_ct_tuple *self; unsigned flows, judged, answered; } peers_ctx;
static int peers_cb(void *ctx, const d2k_ct_tuple *t, const d2k_ct_info *i) {
    peers_ctx *c = ctx;
    const d2k_ct_tuple *me = c->self;
    size_t al = me->family == 6 ? 16 : 4;
    if (t->family != me->family || t->proto != me->proto || memcmp(t->dst, me->dst, al) ||
        memcmp(t->dport_be, me->dport_be, 2)) return 0;
    if (!memcmp(t->src, me->src, al) && !memcmp(t->sport_be, me->sport_be, 2)) return 0;
    c->flows++;
    if (!i->counters_known) return 0;   /* учёт выключен — ответ не судим */
    c->judged++;
    if (me->proto == 6 ? me->family != 6 && i->reply_bytes > i->reply_pkts * 120u : i->reply_pkts > 0)
        c->answered++;
    return 0;
}
static int ct_peers_live(const d2k_ct_tuple *self, unsigned *flows, unsigned *judged, unsigned *answered) {
    if (g_ct_fd < 0) return -1;
    peers_ctx c = { self, 0, 0, 0 };
    if (++g_ct_seq == 0) g_ct_seq = 1;
    if (d2k_ct_dump_fd(g_ct_fd, g_ct_seq, self->family, peers_cb, &c, 200) < 0) return -1;
    *flows = c.flows; *judged = c.judged; *answered = c.answered;
    return 0;
}

static void controller_stop_event(int poll_error,int proto_bad) {
    const char *cause=stop_asked ? "stop.signal" : poll_error ? "stop.poll" :
                      proto_bad ? "stop.protocol_mismatch" : "stop.link_lost";
    d2k_life_event(D2K_DIAG_DIR,"d2kc",(long)getpid(),D2K_RELEASE_ID,
                   cause,stop_asked ? (int)stop_asked : poll_error);
}

static void publish_live(d2k_sched *s,const char *path,const char *catalog,int64_t now) {
    static const char *const events[]={"live.create","live.write","live.rename"};
    static int64_t next[sizeof events/sizeof events[0]];
    enum d2k_live_stage stage;
    if (d2k_sched_publish_live(s,path,catalog,&stage)==0) return;
    int error=errno;
    if (now>=next[stage]) {
        next[stage]=now+60000;
        if (d2k_life_event(D2K_DIAG_DIR,"d2kc",(long)getpid(),D2K_RELEASE_ID,events[stage],error))
            fprintf(stderr,"d2kc: %s errno=%d\n",events[stage],error);
    }
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--version") == 0) { printf("d2kc release=%s wire=%u\n", D2K_RELEASE_ID, D2K_RUNTIME_WIRE); return 0; }
    int offline = d2k_runtime_offline(argc, argv, "d2kc", offline_self_check);
    if (offline >= 0) return offline;
#ifdef D2K_DNS_PILOT
    const char *pilot_hosts=getenv("D2K_DNS_PILOT_HOSTS");
    const char *pilot_ranges="/opt/d2k/files/meta-ranges.txt";
    pid_t pilot_pid=0;
#endif
    /* СВОЯ ДОЛЯ ЯДРА. 500 — половина одного ядра; 0 выключает квоту.
       Значение читается окружением и флагом, чтобы на слабом роутере долю
       можно было снизить без пересборки. */
    unsigned cpu_quota_permille = 500;
    {
        const char *env = getenv("D2K_CPU_QUOTA");
        if (env && *env) {
            long v = strtol(env, NULL, 10);
            if (v >= 0 && v <= 1000) cpu_quota_permille = (unsigned)v;
        }
    }
    const char *health_path = "/tmp/d2k/d2kc.health";
    const char *sock = NULL;
    const char *catpath = "/opt/d2k/catalog.json";
    const char *livepath = NULL;
    const char *logpath = NULL;
    const char *https_path = NULL;
    uint32_t mark = 0x2d;
    uint32_t measure_mark = 0;
    int have_measure_mark = 0;
    const char *dns_configuration = NULL,*dns_addresses=NULL,*dns_routes=NULL;
    const char *shadow_queue = NULL,*newchain_store=NULL;
    const char *synthesis_https_env=getenv("D2K_SYNTHESIS_HTTPS");
    const char *synthesis_record_env=getenv("D2K_SYNTHESIS_RECORD");
    int synthesis_only=0,synthesis_https=synthesis_https_env && !strcmp(synthesis_https_env,"1");
#ifdef D2K_TCP16_NET
    int enable_networks=0;
#endif
    int synthesis_record=synthesis_record_env && !strcmp(synthesis_record_env,"1");

    for (int i = 1; i < argc; i++) {
        const char *f = argv[i];
        if(!strcmp(f,"--synthesis-only")) {synthesis_only=1;}
#ifdef D2K_TCP16_NET
        else if(!strcmp(f,"--tcp16-net")) {enable_networks=1;}
#endif
        else if(!strcmp(f,"--synthesis-https")) {synthesis_https=1;}
        else if(!strcmp(f,"--synthesis-record")) {synthesis_record=1;}
        else if (strcmp(f, "--cpu-quota") == 0 && i + 1 < argc) {
            long v = strtol(argv[++i], NULL, 10);
            if (v >= 0 && v <= 1000) cpu_quota_permille = (unsigned)v;
        }
        else if (strcmp(f, "--health-file") == 0 && i + 1 < argc) { health_path = argv[++i]; }
        else if (strcmp(f, "--control") == 0 && i + 1 < argc) { sock = argv[++i]; }
        else if (strcmp(f, "--newchain-store") == 0 && i + 1 < argc) { newchain_store = argv[++i]; }
        else if (strcmp(f, "--shadow-queue") == 0 && i + 1 < argc) { shadow_queue = argv[++i]; }
#ifdef D2K_TRUSTED_DOH
        else if (!strcmp(f,"--provider-ips") && i+1<argc) provider_ips_path=argv[++i];
#endif
        else if (strcmp(f,"--dns-upstreams")==0 && i+1<argc) {dns_configuration=argv[++i];}
        else if (strcmp(f,"--dns-addresses")==0 && i+1<argc) {dns_addresses=argv[++i];}
        else if (strcmp(f,"--dns-routes")==0 && i+1<argc) {dns_routes=argv[++i];}
        else if (strcmp(f, "--catalog") == 0 && i + 1 < argc) { catpath = argv[++i]; }
        else if (strcmp(f, "--live") == 0 && i + 1 < argc) { livepath = argv[++i]; }
        else if (strcmp(f, "--log") == 0 && i + 1 < argc) { logpath = argv[++i]; }
        else if (strcmp(f, "--https-cache") == 0 && i + 1 < argc) { https_path = argv[++i]; }
        else if (strcmp(f, "--mark") == 0 && i + 1 < argc) {
            mark = (uint32_t)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(f, "--measure-mark") == 0 && i + 1 < argc) {
            measure_mark = (uint32_t)strtoul(argv[++i], NULL, 0);
            have_measure_mark = 1;
        } else {
            usage();
            return 2;
        }
    }
    /* An explicit HTTPS mode takes precedence over the service's record default. */
    if(synthesis_https)synthesis_record=0;
    if (!sock) { usage(); return 2; }
    if(synthesis_only && (!shadow_queue || !newchain_store)) {
        fprintf(stderr,"d2kc: SYNTHESIS_ONLY requires SHADOW and NEWCHAIN\n");return 2;
    }
    if(newchain_store && !shadow_queue) {fprintf(stderr,"d2kc: NEWCHAIN requires SHADOW (--shadow-queue)\n");return 2;}
#ifdef D2K_DNS_PILOT
    /* Parse --mark before forking. DNS address checks need the verifier
     * mark, not the separate raw measurement mark. Still before threads. */
    int pilot_fd=pilot_hosts?d2k_dns_worker_open(pilot_ranges,&pilot_pid,mark):-1;
#endif

    /* Тот же приём, что в d2kd.c и ctlprobe.c: процесс не имеет права умирать
       оттого, что собеседник отвалился между записями. */
    /* Журнал открываем САМИ, а не перенаправлением снаружи: start-stop-daemon
       с -b потоки потомка не наследует — проверено на роутере, файл оставался
       нулевой длины при исправно работающем движке. Ровно то же было у
       Go-стороны, и там это тоже кончилось ключом. */
    if (logpath) {
        FILE *lf = freopen(logpath, "a", stdout);
        if (!lf) {
            fprintf(stderr, "d2kc: не открыть журнал %s: %s\n", logpath, strerror(errno));
            return 1;
        }
        (void)dup2(fileno(stdout), fileno(stderr));
        setvbuf(stdout, NULL, _IOLBF, 0);
    }

    d2k_life_start(D2K_DIAG_DIR,health_path,"d2kc");
    /* Retire the optional recorder on upgrade, keeping lifecycle.log. */
    if(d2k_diag_enabled(D2K_DIAG_DIR)) (void)d2k_diag_toggle(D2K_DIAG_DIR,0);
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa = {0};
    sigemptyset(&sa.sa_mask);
    sa.sa_sigaction = on_signal;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
#ifdef D2K_TRUSTED_DOH
    d2k_verify_doh_set_tls(d2k_doh_trusted_tls_open);
    d2k_verify_page_set_tls(d2k_http1_trusted_tls_open);
    d2k_verify_dot_set_probe(d2k_dot_trusted_probe);
    d2k_verify_plain_dns_set_probe(d2k_plain_dns_probe);
#endif

    d2k_catalog cat;
    memset(&cat, 0, sizeof cat);
    char err[512];
    if (d2k_catalog_load(catpath, &cat, err, sizeof err) != 0) {
        /* Каталога может не быть вовсе — это первый запуск, а не отказ.
           Отличить «нет файла» от «файл битый» обязательно: во втором случае
           молча начать с чистого листа значило бы потерять всё знание и не
           сказать об этом. */
        if (access(catpath, F_OK) == 0) {
            fprintf(stderr, "d2kc: каталог %s не разобрался: %s\n", catpath, err);
            return 1;
        }
        memset(&cat, 0, sizeof cat);
        printf("d2kc: каталога %s нет — начинаю с пустого\n", catpath);
    }

    if(!cat.groups) cat.groups=calloc(1,sizeof *cat.groups);
    if(!cat.groups) {
        fprintf(stderr,"d2kc: нет памяти под наблюдения семейств\n");
        d2k_catalog_free(&cat);return 1;
    }
    /* Без рабочего файла на флеше (диск полон, каталог только для чтения,
       нет дескриптора или отображения) обучение семейств ОТКЛЮЧЕНО, а не
       перенесено в память: история остаётся в каталоге как есть, точные
       подтверждённые планы работают. Отказ запуска стоил бы их всех. */
    if(d2k_group_store_open(cat.groups,catpath))
        fprintf(stderr,"d2kc: ДЕГРАДАЦИЯ: файловое хранилище наблюдений семейств рядом с %s "
                       "не создалось — обучение семейств и их области отключены, история "
                       "семейств в каталоге сохраняется без изменений; точные планы работают\n",
                catpath);
    if(cat.groups->store_failed && cat.groups->preserved_len && !cat.groups->preserved_map)
        fprintf(stderr,"d2kc: ДЕГРАДАЦИЯ: историю семейств в %s не удалось отобразить для "
                       "обратной записи — сохранение каталога отключено, файл на флеше не "
                       "меняется; точные планы работают\n", catpath);
    int fd = d2k_link_open(sock, err, sizeof err);
    if (fd < 0) {
        fprintf(stderr, "d2kc: связь с датапатом %s: %s\n", sock, err);
        d2k_catalog_free(&cat);
        return 1;
    }

    /* Do not send catalog commands or start measurements before the peer
       proves it uses this key layout. Old greetings have shorter keys and
       cannot be safely interpreted as version-4 traffic. */
    d2k_ev greeting;
    if (d2k_link_greeting(fd, 2000, &greeting, err, sizeof err) != 0) {
        fprintf(stderr, "d2kc: %s\n", err);
        d2k_link_close(fd);
        d2k_catalog_free(&cat);
        return 1;
    }

    d2k_sched *s = d2k_sched_new(&cat, fd, mark);
    if (!s) {
        fprintf(stderr, "d2kc: планировщик не завёлся: %s\n",
                strerror(errno ? errno : EIO));
        d2k_link_close(fd);
        d2k_catalog_free(&cat);
        return 1;
    }
    /* КОНТРАКТЫ ПРИБОРА (§20, поле 30.11.2026): файл рядом с каталогом,
       права 0600. Полный подписанный путь живёт только здесь и в памяти
       планировщика; в журнал идёт лишь число записей (см. d2k_sched).
       Файл перечитывается на ходу (ревью 02.12.2026): подпись истекает и
       обновляется без перезапуска службы, а срок сравнивается с Unix-временем,
       а не со временем с запуска процесса. */
    char contract_path[512];
    contract_path[0] = '\0';
    {
        const char *slash = strrchr(catpath, '/');
        size_t dir = slash ? (size_t)(slash - catpath + 1) : 0;
        if (dir + sizeof "volume-contract" <= sizeof contract_path) {
            memcpy(contract_path, catpath, dir);
            memcpy(contract_path + dir, "volume-contract", sizeof "volume-contract");
        }
    }
    if (contract_path[0]) volume_contract_reload(s, contract_path);
    char family_path[512];
    const char *family_slash=strrchr(catpath,'/');
    size_t family_dir=family_slash?(size_t)(family_slash-catpath+1):0;
    if(family_dir+sizeof "ipv4-fallback"<=sizeof family_path) {
        memcpy(family_path,catpath,family_dir);
        memcpy(family_path+family_dir,"ipv4-fallback",sizeof "ipv4-fallback");
        d2k_sched_family_path(s,family_path);
    }
#ifdef D2K_TRUSTED_DOH
    d2k_sched_set_plain_trial(s,d2k_plain_dns_prepare,d2k_plain_dns_run_trial);
#endif
    if(d2k_sched_set_shadow(s,shadow_queue)) {
        fprintf(stderr,"d2kc: не удалось включить очередь тени: %s\n",strerror(errno));
        d2k_sched_free(s);d2k_link_close(fd);d2k_catalog_free(&cat);return 2;
    }
    d2k_sched_set_measure_mark(s, have_measure_mark ? measure_mark : mark);
    int dns_reload_error=0;
    if(dns_configuration && d2k_sched_doh_discover(s,dns_configuration,dns_addresses)<0) {
        dns_reload_error=1;
        fprintf(stderr,"d2kc: DNS configuration snapshot rejected; previous registry retained\n");
    }
    d2k_sched_set_ct_query(s, ct_query_live);
    d2k_sched_set_udp_snapshot_query(s,ct_query_udp_snapshot);
    d2k_sched_set_voice_reply_query(s, ct_voice_progress);
    g_ct_fd = d2k_ct_open();
    if (g_ct_fd >= 0 && d2k_ct_probe_fd(g_ct_fd, ++g_ct_seq, 200) == 1) {
        d2k_sched_set_ct_peers(s, ct_peers_live);
        printf("d2kc: наблюдение потоков по conntrack включено (только чтение счётчиков)\n");
    } else {
        printf("d2kc: ctnetlink недоступен, источник счётчиков — /proc/net/nf_conntrack\n");
        if (g_ct_fd >= 0) { close(g_ct_fd); g_ct_fd = -1; }
    }
    d2k_sched_set_send_cap(s, greeting.send_maxlen);
    d2k_raw_set_segment_max(d2k_arm_segment(greeting.send_maxlen));

    d2k_sched_set_say(s, sched_say, NULL);
    /* Контракты загружаются раньше, чем появляется приёмник журнала, поэтому
       сообщение о них подаётся здесь: иначе факт загрузки в поле не виден. */
    if (d2k_sched_contracts_count(s) > 0) {
        char cmsg[96];
        snprintf(cmsg, sizeof cmsg, "контрактов прикладных ресурсов: %d",
                 d2k_sched_contracts_count(s));
        sched_say(NULL, cmsg);
    }

    /* Зонд HTTPS — с меткой зондов контроллера: через очередь, с уже
       подтверждённым планом имени, без нового обнаружения. */
    d2k_httpsprobe *hp = synthesis_only?NULL:d2k_httpsprobe_new(mark, NULL);
    if (!hp && !synthesis_only) {
        fprintf(stderr, "d2kc: зонд HTTPS не завёлся — вставка провайдера в HTTP "
                        "будет идти клиенту как есть\n");
    }
#ifdef D2K_TRUSTED_DOH
    if(provider_ips_path && d2k_provider_ips_load(&provider_ips,provider_ips_path,0))
        provider_ips.dirty=1; /* Publish an empty boot-local set, never import the old DNS cache. */
#endif
    /* Кэш HTTPS переживает перезапуск (ревью I2): иначе первый заход после
       каждого перезапуска снова видел бы портал. Рядом с каталогом. */
    char https_buf[D2K_CATALOG_PATH_MAX + 32];
    if (!https_path) {
        const char *slash = strrchr(catpath, '/');
        size_t dirlen = slash ? (size_t)(slash - catpath + 1) : 0;
        if (dirlen < sizeof https_buf - 20) {
            memcpy(https_buf, catpath, dirlen);
            snprintf(https_buf + dirlen, sizeof https_buf - dirlen, "https-cache.txt");
            https_path = https_buf;
        }
    }
    /* Поиск обхода HTTP и его подтверждённые планы — рядом с каталогом. */
    g_link_fd = fd;
    g_probe_mark = mark;
    static char plans_buf[D2K_CATALOG_PATH_MAX + 32];
    {
        const char *slash = strrchr(catpath, '/');
        size_t dirlen = slash ? (size_t)(slash - catpath + 1) : 0;
        if (dirlen < sizeof plans_buf - 20) {
            memcpy(plans_buf, catpath, dirlen);
            snprintf(plans_buf + dirlen, sizeof plans_buf - dirlen, "http-plans.txt");
            g_http_plans = plans_buf;
        }
    }
    g_hr = synthesis_only?NULL:d2k_hs_runner_new();
    if (g_hr) {
        d2k_hs_ops ops = {hs_open_port, hs_close_port, hs_set_probe, hs_del_probe, hs_set_plan,
                          hs_del_plan, hs_start, hs_say, hs_changed, NULL};
        g_hs = d2k_httpsearch_new(&ops);
        if (g_hs) { hs_measured_poisons(g_hs, &cat); }
    }
    if (g_hs && !synthesis_only) {
        d2k_httpdeliver_cfg hcfg = {
            .listen_port = 18080, .probe_port = 80,
            .probe_ms = (uint16_t)d2k_hs_probe_ms, .mark = g_probe_mark,
            .install_rules = 1, .origin = d2k_httpdeliver_original_dst, .origin_ctx = NULL
        };
        g_hd = d2k_httpdeliver_new(&hcfg);
        if (!g_hd) {
            fprintf(stderr, "d2kc: приёмник HTTP-диапазонов не завёлся — "
                            "перехват не ставится, действующий трафик без изменений\n");
        } else {
            printf("d2kc: приёмник HTTP-диапазонов готов, порт %u (прослушивание только при активных привязках)\n",
                   (unsigned)d2k_httpdeliver_port(g_hd));
        }
    }
    if (!g_hs && !synthesis_only) {
        fprintf(stderr, "d2kc: поиск обхода HTTP не завёлся — вставка в HTTP без HTTPS "
                        "останется как есть\n");
    } else if (g_hs && g_http_plans) {
        size_t nl = 0;
        char herr[300];
        if (d2k_httpsearch_load(g_hs, g_http_plans, &nl, herr, sizeof herr) != 0) {
            fprintf(stderr, "d2kc: планы HTTP не прочитаны: %s\n", herr);
        } else if (nl) {
            printf("d2kc: планы HTTP %s: имён %zu поставлено датапату\n", g_http_plans, nl);
        }
    }
    if (hp && https_path) {
        static d2k_httpsprobe_result push[D2K_HTTPSPROBE_NAMES];
        size_t np = 0, nl = 0;
        char herr[300];
        if (d2k_httpsprobe_load(hp, https_path, now_ms(), (int64_t)time(NULL), push,
                                D2K_HTTPSPROBE_NAMES, &np, &nl, herr, sizeof herr) != 0) {
            fprintf(stderr, "d2kc: кэш HTTPS не прочитан, начинаю с пустого: %s\n", herr);
        } else {
            for (size_t i = 0; i < np; i++) { http_push(fd, push[i].host, push[i].ttl_s); }
            if (nl) {
                printf("d2kc: кэш HTTPS %s: имён %zu, к датапату с 307 — %zu\n",
                       https_path, nl, np);
            }
        }
    }

    /* ИЗМЕРИТЕЛЬ TCP — ПЕРЕНЕСЁННЫЙ «ПОИСК ПО ДОМЕНУ», а не прежнее дерево.
     *
     * Прежнее (core/verdict.c) отвечало только на вопрос «какого класса
     * блокировка» и на этом кончалось: чем брать коробку, выяснял уже
     * планировщик отдельными вопросами через датапат. Перенесённый отвечает на
     * оба вопроса сразу и своими сокетами — фаза свойств и перебор отравлений
     * живут внутри того же вызова, — и возвращает НАЙДЕННОЕ ПЛЕЧО. Сверка с
     * оригиналом на живой линии: docs/field/2026-09-14-port-correspondence.md.
     *
     * Крючок, а не правка планировщика: тесты подменяют эту же точку, чтобы
     * утверждать развилку по транспорту, не выходя в сеть. */
    synthesis_catalog_path=catpath;
    /* Keep research searches out of the restored working controller. An
       experimental result must not delay or short-circuit its measurements. */
    d2k_detect_synthesis_set(synthesis_only ? synthesis_session_provider :
                             synthesis_https ? synthesis_https_provider : NULL);
    d2k_sched_application_synthesis_hook=synthesis_only ? application_synthesis_dispatch : NULL;
    d2k_sched_https_record_synthesis_hook=synthesis_record && !synthesis_only ?
        record_synthesis_dispatch : NULL;
    d2k_sched_form_ver_hook=d2k_verify_probe_form_on;
    d2k_sched_tcp_hook = d2k_detect_sched_tcp;
    /* Свои подтверждённые планы — до полного замера (задача 32, ТЗ §3.4):
     * базовый вопрос донора отдельно, тем же измерителем. */
    d2k_sched_tcp_base_hook = d2k_detect_sched_tcp_base;
    /* Дополнения полного прогона — ответ уже снятой базы, белое имя сети
     * приманкой и знание о коробке из каталога — едут в d2k_sched_tcp_extra
     * через тот же крючок. Прежде у каждого был свой: четыре сигнатуры и
     * каскад выбора в планировщике (23.10.2026). QUIC свой путь сохраняет
     * (core/quicprobe.c). */
    /* Перепроверка адреса с вердиктом address — сначала один нейтральный
     * байт, до любого триггера (задача 54). */
    d2k_sched_tcp_ack_hook = d2k_detect_sched_tcp_ack;
    d2k_sched_quic_base_hook = d2k_quic_base;
    d2k_sched_quic_seeded_hook = d2k_quic_run_seeded;

    /* Знание из каталога — датапату СРАЗУ: он состояния между запусками не
       хранит, и без этого прохода каждая уже изученная цель начинала бы поиск
       заново. Сам проход идёт порциями в цикле ниже — залпом он создавал бы
       окно, в котором датапату некуда сказать про живой трафик. */
    if(d2k_sched_set_newchain(s,newchain_store)) {
        fprintf(stderr,"d2kc: NEWCHAIN store path rejected\n");d2k_sched_free(s);d2k_link_close(fd);d2k_catalog_free(&cat);return 2;
    }
    if(d2k_sched_set_synthesis_only(s,synthesis_only)) {
        fprintf(stderr,"d2kc: SYNTHESIS_ONLY dependencies rejected\n");return 2;
    }
    if(!synthesis_only)d2k_sched_tcp16_open(s,catpath,now_ms());
    if(synthesis_only)printf("d2kc: SYNTHESIS_ONLY=1: старый поиск и восстановление каталога отключены; цели владельца — в DIRECT тени\n");
    else if(synthesis_record)printf("d2kc: SYNTHESIS_RECORD=1: проверка TLS-записей только после измеренного обрыва приёма\n");
    else if(synthesis_https)printf("d2kc: SYNTHESIS_HTTPS=1: HTTPS-опыты включены в рабочем контроллере\n");
    /* Restore acknowledged bindings before admitting client events or old
       catalog work. Five seconds bounds startup on a broken control peer;
       unresolved writes stay protected and retry through normal polling. */
    int64_t restore_until=now_ms()+5000;
    while(d2k_sched_newchain_pending(s) && now_ms()<restore_until) {
        d2k_ev e;int rc=d2k_link_next(fd,&e,200,err,sizeof err);
        if(rc<0)break;
        if(rc==0 && (e.kind==D2K_EV_ACK || e.kind==D2K_EV_PROTO))d2k_sched_event(s,&e);
    }
    if(d2k_sched_newchain_pending(s))sched_say(NULL,"NEWCHAIN: restoration awaiting datapath ACK; pending ownership retained");
    (void)d2k_sched_sync(s);

    printf("d2kc: запущен, сокет %s, каталог %s (%zu коробок), метка 0x%x\n",
           sock, catpath, cat.n_boxes, (unsigned)mark);
    fflush(stdout);

    /* Счётчики событий. Заведены измеренной нуждой: первый живой прогон
       молчал, и отличить «датапат не подозревает» от «связь есть, а событий не
       идёт» было нечем — а это разные беды, одна про линию, другая про нас. */
    unsigned long seen_events = 0, seen_hello = 0, seen_suspect = 0;
    unsigned long seen_exchange = 0, seen_applied = 0, seen_refused = 0;
    /* Версия провода: объявлена ли вообще и совпала ли. Оба «нет» означают
       «мы не знаем, с кем говорили», и оба обязаны быть слышны. */
    int proto_seen = 1, proto_bad = 0;
#ifdef D2K_TCP16_NET
    n16_service *networks=NULL;
    int64_t net_tick_at=now_ms();
    if(enable_networks && !synthesis_only) {
        networks=n16_start(d2k_sched_tcp16_history(s),fd,measure_mark,mark,
                           greeting.send_maxlen,catpath,net_tick_at);
        if(!networks)fprintf(stderr,"d2kc: TCP16 network controls unavailable\n");
    }
#endif
    int64_t last_report = now_ms();

    /* Путь вида для панели: рядом с каталогом, если не задан явно. Панель
       читает его и больше ничего о движке не знает (см. d2k_sched_write_live). */
    char livebuf[D2K_CATALOG_PATH_MAX + 16];
    if (!livepath) {
        const char *slash = strrchr(catpath, '/');
        size_t dirlen = slash ? (size_t)(slash - catpath + 1) : 0;
        if (dirlen < sizeof livebuf - 10) {
            memcpy(livebuf, catpath, dirlen);
            snprintf(livebuf + dirlen, sizeof livebuf - dirlen, "live.json");
            livepath = livebuf;
        }
    }
    int64_t last_live = 0;

    int64_t last_tick = now_ms(), last_save = last_tick;
    size_t last_hd_deliveries = 0;
#ifdef D2K_TRUSTED_DOH
    int64_t last_ip_save=last_tick;
#endif
    int64_t last_dns_save=0;
    uint64_t saved_catalog_revision = 0; /* load migrations and startup changes still need saving */
    int link_lost = 0, poll_error = 0;

    int64_t dns_reload_at=0;
    int64_t contract_reload_at=0;
    int journal_pipe[2]={-1,-1};pthread_t journal_thread;int journal_started=0;
    dns_journal_reader journal_reader={.output=-1};
    journal_reader.openwrt=access("/etc/openwrt_release",F_OK)==0 && access("/bin/ndmc",X_OK)!=0;
    if(dns_configuration && (journal_reader.openwrt || access("/bin/ndmc",X_OK)==0) && pipe(journal_pipe)>=0) {
        journal_reader.output=journal_pipe[1];
        int flags=fcntl(journal_pipe[0],F_GETFL,0);
        int output_flags=fcntl(journal_pipe[1],F_GETFL,0);
        if(flags>=0 && output_flags>=0 &&
           !fcntl(journal_pipe[0],F_SETFL,flags|O_NONBLOCK) &&
           !fcntl(journal_pipe[1],F_SETFL,output_flags|O_NONBLOCK) &&
           !pthread_create(&journal_thread,NULL,dns_journal_run,&journal_reader))journal_started=1;
        if(!journal_started){close(journal_pipe[0]);close(journal_pipe[1]);journal_pipe[0]=journal_pipe[1]=-1;}
    }
#ifdef D2K_TRUSTED_DOH
    struct d2k_dns_capture *dns_capture=dns_configuration ? d2k_dns_capture_open() : NULL;
    dns_observer dns_observed={.sched=s};
#endif
#ifdef D2K_DNS_PILOT
    d2k_dns_runtime *dns_pilot=NULL;
    const t16_history *dns_lines=NULL;
    int64_t lease_retry=0;
    const char *lease_script=getenv("D2K_DNS_PILOT_LEASE");
    if(pilot_fd>=0) {
        const char *lan=getenv("D2K_DNS_PILOT_LAN"),*prefix=getenv("D2K_DNS_PILOT_PREFIX");
        const char *bridge=getenv("D2K_DNS_PILOT_BRIDGE");
        struct in_addr local;
        if(!lan && !prefix && !bridge) {
            dns_pilot=d2k_dns_runtime_open(0,53);
            lan="127.0.0.1";
        } else if(lan && prefix && bridge && inet_pton(AF_INET,lan,&local)==1 &&
                  *prefix && strlen(prefix)<=2 && !prefix[strspn(prefix,"0123456789")]) {
            dns_pilot=d2k_dns_runtime_lan(0,ntohl(local.s_addr),(unsigned)atoi(prefix),bridge);
        }
        const char *local6=getenv("D2K_DNS_PILOT_LAN6");
        if((local6 && !d2k_dns_runtime_ipv6(dns_pilot,bridge,local6)) ||
           !d2k_dns_runtime_scope(dns_pilot,pilot_hosts) ||
           !d2k_dns_runtime_attach(dns_pilot,pilot_fd,pilot_ranges)) {
            d2k_dns_runtime_close(dns_pilot);dns_pilot=NULL;
            d2k_dns_worker_close(pilot_pid);pilot_pid=0;
        } else {
            int watching=bridge && d2k_dns_capture_syn(dns_capture,bridge,d2k_dns_pending_syn_failed,
                                                        d2k_dns_runtime_queue(dns_pilot));
            if(bridge && !watching)fprintf(stderr,"d2kc: DNS SYN observation unavailable\n");
#ifdef D2K_RETRY_RUNTIME
            if(watching && !strcmp(bridge,"br0") && getenv("D2K_SYN_RETRY") &&
               !strcmp(getenv("D2K_SYN_RETRY"),"1") && dns_capture) {
                d2k_dns_capture_on_timeout(dns_capture,retry_timeout,NULL);
                fprintf(stderr,"d2kc: syn-retry enabled br0 TCP/443\n");
            }
#endif
            const char *migration=getenv("D2K_DNS_MIGRATE");
            if(bridge && migration && !d2k_dns_runtime_migrate(dns_pilot,migration))
                fprintf(stderr,"d2kc: DNS migration unavailable, retry on start\n");
            d2k_sched_on_address_failure(s,d2k_dns_pending_failed,d2k_dns_runtime_queue(dns_pilot));
            d2k_dns_runtime_on_retry(dns_pilot,d2k_sched_dns_retry,d2k_sched_dns_unreachable,s);
            if(watching)dns_observed.runtime=dns_pilot;
            if(watching && lease_script && getenv("D2K_DNS_PILOT_POLICY") &&
               !strcmp(getenv("D2K_DNS_PILOT_POLICY"),"default"))
                dns_lines=d2k_sched_tcp16_history(s);
            fprintf(stderr,"d2kc: DNS cache %s:%u\n",lan,(unsigned)d2k_dns_runtime_port(dns_pilot));
        }
        close(pilot_fd);
    }
#endif
#ifdef D2K_DNS_PILOT
    int capture_wake=d2k_dns_capture_wake_fd(dns_capture);
#endif
    ct_worker_start();
    while (!stop_asked) {
        int64_t dns_now=now_ms();
#ifdef D2K_DNS_PILOT
        if(dns_lines)d2k_dns_runtime_network(dns_pilot,dns_lines->line,catpath);
#endif
        d2k_sched_event_time(s,dns_now);
#ifdef D2K_TRUSTED_DOH
        d2k_dns_capture_drain_full(dns_capture,dns_now,observe_dns_question,observe_dns_answer,&dns_observed);
        if(provider_ips.dirty && provider_ips_path && dns_now-last_ip_save>=100) {
            if(d2k_provider_ips_save(&provider_ips,provider_ips_path,(uint64_t)time(NULL)))
                fprintf(stderr,"d2kc: provider IP registry save failed\n");
            last_ip_save=dns_now;
        }
#endif
        if(contract_path[0] && dns_now>=contract_reload_at) {
            volume_contract_reload(s, contract_path);
            contract_reload_at=dns_now+1000;
        }
        if(dns_configuration && dns_now>=dns_reload_at) {
            int failed=d2k_sched_doh_discover(s,dns_configuration,dns_addresses)<0;
            if(failed && !dns_reload_error)
                fprintf(stderr,"d2kc: DNS configuration snapshot rejected; previous registry retained\n");
            dns_reload_error=failed;dns_reload_at=dns_now+1000;
            if(dns_routes && d2k_sched_dns_routes(s,dns_routes)<0)
                fprintf(stderr,"d2kc: DNS routing snapshot could not be published\n");
            if(dns_routes) {
                char applied[4096+sizeof ".applied"];
                int n=snprintf(applied,sizeof applied,"%s.applied",dns_routes);
                if(n>0 && (size_t)n<sizeof applied)d2k_sched_dns_routed(s,applied);
            }
        }
        (void)d2k_runtime_heartbeat(health_path, greeting.release_id, 1, 1, 1);
        struct pollfd pfd[7+DNS_EXTRA_FDS];
        pfd[0].fd = fd;                       pfd[0].events = POLLIN; pfd[0].revents = 0;
        pfd[1].fd = d2k_sched_wake_fd(s);     pfd[1].events = POLLIN; pfd[1].revents = 0;
        pfd[2].fd = d2k_httpsprobe_wake_fd(hp); pfd[2].events = POLLIN; pfd[2].revents = 0;
        pfd[3].fd = d2k_hs_runner_wake_fd(g_hr); pfd[3].events = POLLIN; pfd[3].revents = 0;
        pfd[4].fd = journal_pipe[0];           pfd[4].events = POLLIN; pfd[4].revents = 0;

        int64_t t = now_ms();
        int wait = (int)(TICK_MS - (t - last_tick));
        if (wait < 0) { wait = 0; }
        int queue_wait = d2k_sched_queue_wait_ms(s,t);
        int64_t queue_due = queue_wait < 0 ? -1 : t + queue_wait;
        if (queue_wait >= 0 && queue_wait < wait) wait = queue_wait;
        int sync_wait = d2k_sched_sync_wait_ms(s, t);
        if (sync_wait >= 0 && sync_wait < wait) wait = sync_wait;
        /* СВОЯ ДОЛЯ ЯДРА. Свой расход читаем у ядра, а не оцениваем: если за
           окно съели больше квоты, добавляем паузу к ожиданию событий. Очередь
           и работа не режутся — замедляется только темп, с которым движок
           тратит процессор. */
        static int quota_ready;
        if (!quota_ready) {
            d2k_cpuquota_set_global(cpu_quota_permille);
            quota_ready = 1;
            if (cpu_quota_permille)
                fprintf(stderr, "d2kc: квота процессора %u/1000 ядра\n", cpu_quota_permille);
            else
                fprintf(stderr, "d2kc: квота процессора выключена\n");
        }
        /* Главный круг тоже часть процесса: перед ожиданием событий спрашиваем
           общую квоту, ту же, что спрашивают рабочие потоки. */
        d2k_cpuquota_gate();

        nfds_t count=5;
#ifdef D2K_DNS_PILOT
        if(dns_pilot) {
            d2k_dns_runtime_prepare(dns_pilot,pfd+5,now_ms(),&wait);
            count+=D2K_DNS_FDS;
        }
        /* Waiting for the 3 s maintenance tick folds independent SYNs
         * into one timestamp. Wake on the existing filtered LAN socket.
         * The next iteration drains both queues in the usual order. */
        nfds_t capture_slot=count;
        if(capture_wake>=0)pfd[count++]=(struct pollfd){.fd=capture_wake,.events=POLLIN};
#endif
#ifdef D2K_TCP16_NET
        nfds_t net_slot=count;
        if(networks)pfd[count++]=(struct pollfd){.fd=n16_wake_fd(networks),.events=POLLIN};
#endif
        int pr = poll(pfd, count, wait);
#ifdef D2K_DNS_PILOT
        if(pr>0 && capture_wake>=0 && (pfd[capture_slot].revents&(POLLERR|POLLHUP|POLLNVAL)))
            capture_wake=-1;
        if(pr>=0 && dns_pilot) {
            d2k_dns_runtime_dispatch(dns_pilot,pfd+5,now_ms());
            if(lease_script && now_ms()>=lease_retry && !d2k_dns_runtime_gate(dns_pilot,lease_script,
               getenv("D2K_DNS_PILOT_BRIDGE"),getenv("D2K_DNS_PILOT_LAN"),
               getenv("D2K_DNS_PILOT_POLICY"),now_ms())){
                fprintf(stderr,"d2kc: DNS cache lease unavailable, leaving native DNS active\n");
                lease_retry=now_ms()+5000;
            }
        }
#endif
        if (pr < 0 && errno != EINTR) {
            poll_error=errno;
            fprintf(stderr, "d2kc: poll: %s\n", strerror(errno));
            break;
        }
        /* poll may have slept for almost a full scheduler tick. */
        d2k_sched_event_time(s,now_ms());
        if(pr>0 && (pfd[4].revents&POLLIN)) {
            char domain[256];
            while(read(journal_pipe[0],domain,sizeof domain)==sizeof domain) {
                domain[sizeof domain-1]=0;
                (void)d2k_sched_dns_journal_error(s,domain);
                observe_meta_name(domain);
            }
        }

        if (pr > 0 && (pfd[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            /* Читаем всё, что уже пришло, а не по одному событию за круг:
               датапат за секунду присылает сотни наблюдений, и круг poll на
               каждое был бы чистой тратой. Нулевой потолок — «только то, что
               уже в буфере». */
            for (;;) {
                int drained = 0;
                for (; drained < 256; drained++) {
                    d2k_ev ev;
                    err[0] = '\0';
                    int lrc = d2k_link_next(fd, &ev, 0, err, sizeof err);
                    if (lrc != 0) {
                        /* Кадр прочитан, но не принят (чужой формат, нет
                           обязательных полей) — он пропущен, канал цел. Молчать
                           нельзя: иначе невозможно отличить потерянный ACK от
                           отвергнутого (зависший cleanup, задание 02 28.10). Обрыв
                           связи сюда не попадает — о нём скажет peer_closed ниже. */
                        if (lrc < 0 && err[0] && d2k_link_peer_closed(fd) != 1) {
                            fprintf(stderr, "d2kc: событие датапата отвергнуто и пропущено: %s\n", err);
                        }
                        break;
                    }
                    seen_events++;
#ifdef D2K_TCP16_NET
                    if(networks && n16_event(networks,&ev))continue;
#endif
                    switch (ev.kind) {
                    case D2K_EV_HELLO:
                        seen_hello++; observe_meta_name(ev.name);
#ifdef D2K_DNS_PILOT
                        if(dns_pilot && ev.transport==6 && ev.name[0] &&
                           (ev.client_side==D2K_CLIENT_SIDE_LOW || ev.client_side==D2K_CLIENT_SIDE_HIGH)){
                            int low=ev.client_side==D2K_CLIENT_SIDE_LOW;
                            d2k_dns_runtime_client(dns_pilot,ev.name,low?ev.low_ip:ev.high_ip,
                                low?ev.high_ip:ev.low_ip,ev.family,
                                low?ev.high_port:ev.low_port,dns_now);
                        }
#endif
                        break;
                    case D2K_EV_SUSPECT:  seen_suspect++; break;
                    case D2K_EV_EXCHANGE: seen_exchange++; break;
                    case D2K_EV_APPLIED:  seen_applied++; break;
                    case D2K_EV_REFUSED:  seen_refused++; break;
                    case D2K_EV_HTTP_RESPONSE: {
                        static const uint8_t no_trial[16] = {0};
                        (void)d2k_httpsearch_control(g_hs,&ev,now_ms());
                        /* Late portals lack timing proof for replacement, but
                           must still trigger direct verification on a clean
                           catalog. A probe's result belongs to its own job. */
                        if (hp && ev.code == 3 && ev.transport == 6 && ev.high_port == 80 &&
                            !memcmp(ev.trial_id, no_trial, sizeof no_trial))
                            http_portal(hp, fd, &ev, now_ms());
                        break;
                    }
                    case D2K_EV_HTTP_PORTAL:
                        (void)d2k_httpsearch_control(g_hs,&ev,now_ms());
                        if (hp) { http_portal(hp, fd, &ev, now_ms()); }
                        break;
                    default: break;
                    }
                    /* Поиск HTTP: подтверждение своей пробы и исполнение
                       своего плана (сверка по trial ID и Plan ID). */
                    if(ev.kind==D2K_EV_ACK)(void)d2k_httpsearch_control(g_hs,&ev,now_ms());
                    if (g_hs && ev.kind == D2K_EV_ACK && ev.code == D2K_CMD_SET_NAME_PROBE) {
                        d2k_httpsearch_ack(g_hs, ev.trial_id, ((ev.num >> 8) & 0xffu) == 1u, now_ms());
                    } else if (g_hs && ev.kind == D2K_EV_APPLIED) {
                        (void)d2k_httpsearch_control(g_hs,&ev,now_ms());
                    }
                    switch (ev.kind) {
                    case D2K_EV_PROTO:
                        /* ВЕРСИЯ ПРОВОДА. Чужая — работать нельзя: смешанная пара
                           не падает и не ругается, она молча не даёт
                           подтверждений, и всё измерение уходит в никуда. Лучше
                           громкий отказ сейчас, чем полдня пустых замеров. */
                        proto_seen = 1;
                        /* Предел отправки едет тем же событием и нужен сборке
                           планов: тело фальшивки обязано помещаться в канал. */
                        d2k_sched_set_send_cap(s, ev.send_maxlen);
                        d2k_raw_set_segment_max(d2k_arm_segment(ev.send_maxlen));
                        if (ev.num != (uint32_t)D2K_CTL_PROTO_VERSION) {
                            fprintf(stderr,
                                "d2kc: датапат говорит на версии протокола %u, наша %u — "
                                "работать с такой парой нельзя: подтверждений она не даст, "
                                "а измерения будут пустыми. Обновите d2kd, d2kc и d2kask "
                                "вместе, из одного дерева.\n",
                                (unsigned)ev.num, (unsigned)D2K_CTL_PROTO_VERSION);
                            proto_bad = 1;
                        }
                        break;
                    default: break;
                    }
                    d2k_sched_event(s, &ev);
                }
                /* В обычном потоке ограничиваем круг 256 событиями, чтобы
                   таймеры и планировщик не голодали. После закрытия peer
                   очередь конечна: дочитываем её до EOF, иначе последняя
                   пачка наблюдений теряется перед сохранением каталога. */
                if (drained < 256 || d2k_link_peer_closed(fd) != 1) { break; }
            }
        }
        if (hp && pr > 0 && (pfd[2].revents & POLLIN)) {
            http_probe_done(hp, fd, now_ms(), https_path);
        }
        if (g_hs && pr > 0 && (pfd[3].revents & POLLIN)) {
            d2k_hs_result hr;
            if (d2k_hs_runner_done(g_hr, &hr)) { d2k_httpsearch_result(g_hs, &hr, now_ms()); }
        }
        if (g_hs) { d2k_httpsearch_tick(g_hs, now_ms()); }
        if (g_hd && g_hs) {
            int64_t t = now_ms();
            d2k_hs_delivery ch[D2K_HTTPDELIVER_MAX];
            size_t nch = d2k_httpdeliver_take_changed(g_hd, ch, D2K_HTTPDELIVER_MAX);
            for (size_t i = 0; i < nch; i++) {
                if (d2k_httpsearch_delivery_changed(g_hs, &ch[i], t))
                    fprintf(stderr, "d2kc: HTTP доставка %s: версия изменилась — привязка опыта снята\n",
                            ch[i].host);
            }
            d2k_hs_delivery dl[D2K_HTTPDELIVER_MAX];
            size_t n = d2k_httpsearch_deliveries(g_hs, t, dl, D2K_HTTPDELIVER_MAX);
            /* Idle receiver: no sync, rule reconciliation or listener work
               once there are no live bindings, pending rule cleanup or
               invalidation to publish. */
            if (n || last_hd_deliveries || nch || d2k_httpdeliver_pending(g_hd)) {
                d2k_httpdeliver_sync(g_hd, dl, n, t);
                last_hd_deliveries = n;
            }
        }
        /* Таблица датапата вытесняет давно не нужные записи (LRU): свои
           HTTP-планы ставятся заново раз в 30 мин (ревью M-5). */
        static int64_t last_http_push;
        if (g_hs && now_ms() - last_http_push >= 30ll * 60 * 1000) {
            if (last_http_push) { d2k_httpsearch_push_all(g_hs); }
            last_http_push = now_ms();
        }
        /* PID живого контроллера ещё не означает, что он связан с датапатом:
           закрытый AF_UNIX peer даёт POLLHUP один раз. Не выходя здесь,
           контроллер продолжал бы публиковать live.json с linked=true. */
        int peer_closed = d2k_link_peer_closed(fd);
        if (peer_closed != 0) {
            if (peer_closed < 0) {
                fprintf(stderr, "d2kc: проверка связи с датапатом: %s\n",
                        strerror(errno));
            } else {
                fprintf(stderr, "d2kc: связь с датапатом оборвалась\n");
            }
            link_lost = 1;
            break;
        }
        if (proto_bad) { break; }

        /* Порция прохода по каталогу — ПОСЛЕ чтения событий и до следующего
           круга poll: так между командами всегда есть чтение, и датапату
           всегда есть куда сказать. */
        int more = d2k_sched_sync_step(s);

        t = now_ms();
        if (more || d2k_sched_sync_pending(s) || (queue_due >= 0 && t >= queue_due) ||
            t - last_tick >= TICK_MS || (pr > 0 && (pfd[1].revents & POLLIN))) {
            d2k_sched_tick(s, t);
            last_tick = t;
        }

#ifdef D2K_TCP16_NET
        if(networks && (t>=net_tick_at || (pr>0 && (pfd[net_slot].revents&POLLIN)))) {
            n16_tick(networks,t);
            net_tick_at=t+1000;
        }
#endif
        if (t - last_report >= REPORT_EVERY_MS) {
            size_t n_binds = 0, n_plans = 0;
            for (size_t b = 0; b < cat.n_boxes; b++) {
                n_binds += cat.boxes[b].n_binds;
                n_plans += cat.boxes[b].n_plans;
            }
            long rss, hwm, data, thr;
            self_mem(&rss, &hwm, &data, &thr);
            char mem[160] = "";
            if (rss >= 0) {
                snprintf(mem, sizeof mem, "; память: RSS %ld КиБ (пик %ld), данные %ld КиБ, потоков %ld",
                         rss, hwm, data, thr);
            }
            char line[600];
            snprintf(line, sizeof line,
                     "событий %lu (приветствий %lu, подозрений %lu, обменов %lu, "
                     "применений %lu, отказов %lu), поисков идёт %zu; каталог: коробок %zu, "
                     "привязок %zu, планов %zu%s",
                     seen_events, seen_hello, seen_suspect, seen_exchange,
                     seen_applied, seen_refused, d2k_sched_active(s),
                     cat.n_boxes, n_binds, n_plans, mem);
            sched_say(NULL, line);
            last_report = t;
        }

        if (livepath && t - last_live >= LIVE_EVERY_MS) {
            publish_live(s,livepath,catpath,t);
            if(meta_dirty)(void)publish_meta_names(livepath);
            last_live = t;
        }

        int save_dns=d2k_sched_dns_save_pending(s, saved_catalog_revision) && t - last_dns_save >= 1000;
        if (save_dns || t - last_save >= SAVE_EVERY_MS) {
            if (save_dns)last_dns_save=t;
            if (cat.revision != saved_catalog_revision) {
                if (save_atomic(&cat, catpath, err, sizeof err) != 0) {
                    fprintf(stderr, "d2kc: каталог не сохранён: %s\n", err);
                } else {
                    saved_catalog_revision = cat.revision;
                    d2k_sched_plain_dns_saved(s,d2k_sched_plain_dns_revision(s));
                    printf("d2kc: каталог сохранён (изменение %llu)\n",
                           (unsigned long long)saved_catalog_revision);
                    fflush(stdout);
                }
            }
            last_save = t;
        }
    }

#ifdef D2K_DNS_PILOT
#ifdef D2K_RETRY_RUNTIME
    retry_stop();
#endif
    d2k_sched_on_address_failure(s,NULL,NULL);
    d2k_dns_runtime_close(dns_pilot);
    d2k_dns_worker_close(pilot_pid);
#endif
    controller_stop_event(poll_error,proto_bad);
    ct_worker_stop();
    fprintf(stderr, "d2kc: engine-exit time=%ld pid=%ld signal=%d sender_pid=%d link_lost=%d protocol_mismatch=%d\n",
            (long)time(NULL), (long)getpid(), (int)stop_asked, (int)stop_sender, link_lost, proto_bad);
    if (proto_bad) {
        printf("d2kc: остановлен из-за несовпадения версии протокола\n");
    }
    if (!proto_seen) {
        /* Версии не было вовсе — либо датапат старый (до появления
           объявления), либо событие потерялось. Оба случая одинаково значат
           «мы не знаем, с кем говорили», и молчать об этом нельзя. */
        fprintf(stderr, "d2kc: датапат версию протокола не объявил — "
                        "работоспособность пары НЕ подтверждена\n");
    }
    printf("d2kc: останавливаюсь\n");
    if(journal_started) {
        journal_reader.halt=1;
        pthread_join(journal_thread,NULL);
        close(journal_pipe[0]);close(journal_pipe[1]);
    }
    /* Сперва сказать измерителю бросить, потом уже дожидаться потоков: иначе
       d2k_sched_free досиживает замер до конца, и служба не выходит по
       сигналу (стенд транзита 17.09 повис на этом). Журнал при этом уезжает
       в файл через буфер, поэтому строка выше явно выталкивается — иначе
       «останавливаюсь» не видно ровно тогда, когда его и ищут. */
    fflush(stdout);
    d2k_detect_stop_all();
#ifdef D2K_TCP16_NET
    n16_stop(networks);
#endif
    d2k_httpsprobe_free(hp);
    /* Сперва дождаться зонда (он держит сокет), потом снять свою пробу. */
    d2k_hs_runner_free(g_hr);
    d2k_httpdeliver_free(g_hd);
    d2k_httpsearch_free(g_hs);
#ifdef D2K_TRUSTED_DOH
    d2k_dns_capture_free(dns_capture);
    if(provider_ips.dirty && provider_ips_path &&
       d2k_provider_ips_save(&provider_ips,provider_ips_path,(uint64_t)time(NULL)))
        fprintf(stderr,"d2kc: provider IP registry save failed on shutdown\n");
    d2k_provider_ips_free(&provider_ips);
#endif
    d2k_sched_free(s);
    if (cat.revision != saved_catalog_revision) {
        if (save_atomic(&cat, catpath, err, sizeof err) != 0) {
            fprintf(stderr, "d2kc: каталог не сохранён на выходе: %s\n", err);
        }
    }
    d2k_link_close(fd);
    d2k_catalog_free(&cat);
    return link_lost ? 1 : 0;
}
