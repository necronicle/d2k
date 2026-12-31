/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* The TLS boundary is simulated; HTTP parsing and the owned-stream adapter
 * are production code. This test makes no claim about real TLS on the wire. */
#define d2k_tls_connect_probe fixture_connect
#define d2k_props_contact_on_family fixture_contact
#define d2k_tls_connect_form fixture_form
#define d2k_tls_alpn fixture_alpn
#define d2k_tls_ech_accepted fixture_ech
#define d2k_tls_read fixture_read_tls
#define d2k_tls_write fixture_write_tls
#define d2k_tls_free fixture_free_tls
#define d2k_tls_peer_name fixture_peer_name
#define d2k_tls_version fixture_version
#define d2k_tls_rx_wire_bytes fixture_wire_bytes
#define d2k_tls_rx_record_missing fixture_record_missing
#define d2k_tls_rx_alert fixture_alert
#define d2k_tls_rx_eof fixture_eof
#include "quicconn.c"
#include "verify.c"
#include <assert.h>

static const char *response;
static size_t position;
static char request[8192];
static int connections,freed,fail_tls;
static const d2k_tls_io *expected_io;
static const d2k_tls_probe_seed *expected_seed;
static int token;
static unsigned observed_events;
static int reject_observation;
static int observe_https(void *ctx,const d2k_https_observation *event) {
    assert(ctx==&token && event->ordinal==1);
    observed_events++;
    assert(event->phase==(observed_events==1?D2K_HTTPS_REQUEST_BEGIN:
        observed_events==2?D2K_HTTPS_REQUEST_SENT:D2K_HTTPS_EXCHANGE_END));
    if(observed_events<3) {
        assert(event->request && event->request_length &&
            !memcmp(event->request,"GET /file HTTP/1.1",18));
        assert(position==0);
    } else assert(event->response && event->response->body_complete &&
        event->response->body_bytes==5);
    return reject_observation==(int)observed_events?-1:0;
}
int fixture_connect(const d2k_tls_io *io,const d2k_tls_probe_seed *seed,const char *host,
    int timeout,size_t wire,const uint8_t *alpn,size_t alpn_len,d2k_tls **out,char *err,size_t cap) {
    assert(io==expected_io && seed==expected_seed && !strcmp(host,"example.com"));
    assert(timeout==100 && wire==1200);
    assert(alpn_len==9 && !memcmp(alpn,"\10http/1.1",9));
    connections++;
    if(fail_tls){snprintf(err,cap,"fixture handshake failure");return -1;}
    *out=(d2k_tls *)&token;return 0;
}
static uint8_t alert;
static int raw_close;
static uint8_t h2rx[4096],h2tx[4096];
static size_t nrx,ntx;
static int h2_mode, bad_name;
int fixture_contact(int fd,const char *ip,uint16_t port,d2k_hello h,uint8_t family,
    uint8_t *addr,uint16_t *sport,int *connected) {
    (void)addr;
    assert(fd==-1 && !strcmp(ip,"192.0.2.1") && port==443 && !h.len && family==4);
    *connected=-1;*sport=48000;
    return 0;
}
int fixture_form(int fd,const d2k_tls_io *io,const char *sni,const uint8_t *form,size_t n,
                 int ms,d2k_tls **out,char *err,size_t cap) {
    (void)err;(void)cap;
    assert(h2_mode && fd==-1 && !io && !strcmp(sni,"example.com") && ms==500 && d2k_hello_complete(form,n));
    size_t q=44u+form[43];
    q+=2+dns16(form+q);q+=1+form[q];q+=2;
    int pads=0;
    for(;q+4<=n;q+=4+dns16(form+q+2)) {
        assert(dns16(form+q)!=27);
        if(dns16(form+q)==21)pads++;
    }
    assert(q==n && pads==1);
    *out=(d2k_tls *)&token;
    return 0;
}
int fixture_ech(const d2k_tls *t){(void)t;return 0;}
const char *fixture_alpn(const d2k_tls *t){(void)t;return "h2";}
static void frame(unsigned type,unsigned flags,unsigned stream,const void *p,size_t n) {
    assert(nrx+9+n<=sizeof h2rx);
    uint8_t header[]={0,(uint8_t)(n>>8),(uint8_t)n,type,flags,0,0,0,stream};
    memcpy(h2rx+nrx,header,9);nrx+=9;
    if(n)memcpy(h2rx+nrx,p,n);
    nrx+=n;
}
static int contains(const char *s) {
    for(size_t i=0;i+strlen(s)<=ntx;i++)if(!memcmp(h2tx+i,s,strlen(s)))return 1;
    return 0;
}
static long h2_packets(int fd) {(void)fd;return position==nrx?12:3;}
/* Exercise the real TLS form preparation, upstream of the HTTP mock. The
 * first flight must not advertise a client EncryptedExtensions message
 * that this probe never sends. Keep h2 and every extension offset. */
static void client_settings_offer(void) {
    uint8_t observed[4096],original[4096];size_t n=0;
    assert(!d2k_hello_from_profile(D2K_SHAPE_MODERN,"example.com",observed,sizeof observed,&n));
    size_t q=44u+observed[43];
    q+=2+dns16(observed+q);q+=1+observed[q];
    size_t ext=q,first=q+2;
    assert(first+dns16(observed+ext)==n);
    const uint8_t settings[]={0x44,0x69,0,5,0,3,2,'h','2'};
    size_t add=sizeof settings;
    /* Include GREASE both before and after the offer. */
    size_t pos=first+4+dns16(observed+first+2);
    assert(pos<n && n+add<=sizeof observed);
    memmove(observed+pos+add,observed+pos,n-pos);
    memcpy(observed+pos,settings,add);n+=add;
    observed[3]=(n-5)>>8;observed[4]=n-5;
    observed[7]=(n-9)>>8;observed[8]=n-9;
    observed[ext]=(n-first)>>8;observed[ext+1]=n-first;
    for(int old=0;old<=1;old++) {
        observed[pos+1]=old?0x69:0xcd;
        memcpy(original,observed,n);
        assert(d2k_verify_https_form_set(observed,n,"example.com",0)==
               (D2K_FORM_NO_COMPRESSION|D2K_FORM_NO_ALPS));
        uint8_t hello[4096];https_form_bytes(&active_form,hello);
        char err[160]={0};size_t wire=0;
        d2k_tls_form_probe *p=d2k_tls_form_probe_new(hello,n,err,sizeof err);
        assert(p);
        const uint8_t *out=d2k_tls_form_probe_hello(p,&wire);
        assert(wire==n && !memcmp(original,observed,n));
        unsigned types=0;
        for(q=first;q+4<=wire;q+=4+dns16(out+q+2)) {
            unsigned code=dns16(out+q),len=dns16(out+q+2);
            assert(code!=17513 && code!=17613 && len==dns16(hello+q+2));
            if(q!=pos)assert(code==dns16(hello+q));
            if(!code || code==16)assert(!memcmp(out+q,observed+q,4+len));
            if((code&0x0f0f)==0x0a0a && (code>>8)==(code&255)) {
                unsigned bit=1u<<(code>>12);
                assert(!(types&bit));types|=bit;
            } else assert(q!=pos);
        }
        assert(q==wire);
        d2k_tls_form_probe_free(p);
        d2k_verify_https_form_set(NULL,0,NULL,0);
    }
    puts("TLS form: both ALPS offers suppressed, ALPN, SNI, length and offsets preserved");
}
static void https_h2_cases(void) {
    uint8_t hello[4096];size_t n=0;
    assert(!d2k_hello_from_profile(D2K_SHAPE_MODERN,"example.com",hello,sizeof hello,&n));
    assert(!d2k_verify_https_form_set(hello,n-1,"example.com",0));
    assert(!d2k_verify_https_form_set(hello,n,"other.example",0));
    assert(d2k_verify_https_form_set(hello,n,"example.com",0)==2);
    raw_close=0;h2_mode=1;alert=0;
    d2k_verify_packets_fn old=d2k_verify_packets_hook;
    d2k_verify_packets_hook=h2_packets;
    enum { OK, SHORT, OVER, MISSING_END, RST, WRONG_RANGE, CHALLENGE, BAD_NAME,
           GZIP, REPEAT, DENIED, LENGTHLESS, TRAILER, HUFF, BAD_FRAME, REUSE, REUSE_DENIED, CASES };
    for(int i=0;i<CASES;i++) {
        nrx=ntx=position=0;bad_name=i==BAD_NAME;
        frame(4,0,0,NULL,0);frame(4,1,0,NULL,0);
        uint8_t block[100]={0x88,0x0f,13,1,'5'};size_t size=5;
        if(i==OK || i==WRONG_RANGE) {
            block[0]=0x8a;block[size++]=15;block[size++]=15;
            size+=dh2_encode_string(block+size,i==OK?"bytes 0-4/10":"bytes 1-5/10");
        }
        if(i==CHALLENGE || i==DENIED) {
            block[0]=8;size=1;size+=dh2_encode_string(block+size,i==CHALLENGE?"403":"451");
            if(i==CHALLENGE) {
                block[size++]=0;size+=dh2_encode_string(block+size,"cf-mitigated");
                size+=dh2_encode_string(block+size,"challenge");
            }
        }
        if(i==GZIP){block[size++]=15;block[size++]=11;size+=dh2_encode_string(block+size,"gzip");}
        if(i==LENGTHLESS)size=1;
        if(i==HUFF){block[3]=0x81;block[4]=0x6f;} /* '5' followed by EOS prefix */
        if(i==BAD_FRAME)block[0]=0x82;
        frame(1,0,1,block,1);frame(9,4,1,block+1,size-1);
        frame(0,i==MISSING_END || i==RST || i==TRAILER?0:1,1,"hello!",i==SHORT?4:i==OVER?6:5);
        if(i==RST)frame(3,0,1,"\0\0\0\10",4);
        if(i==TRAILER)frame(1,5,1,NULL,0);
        int reuse=i==REUSE || i==REUSE_DENIED;
        if(i==REPEAT || reuse) {
            if(i==REUSE_DENIED)block[0]=0x8d; /* :status 404 */
            frame(1,4,3,block,size);frame(0,1,3,"hello",5);
        }
        d2k_verify_budget_set(i==REPEAT?5:reuse?1:0);
        d2k_verify_tcp_reuse_set(reuse);
        d2k_ver_result r=d2k_verify_probe_path_range_on(-1,"192.0.2.1",443,"example.com",
                500,n,0,i==GZIP,0,"/file",i==OK || i==WRONG_RANGE?5:0);
        d2k_verify_tcp_reuse_set(0);
        if(i==BAD_NAME){assert(r.level==D2K_VER_HANDSHAKE && !ntx && !r.http_request_sent);continue;}
        assert(r.http_version==2 && r.http_request_sent && contains("PRI * HTTP/2.0") &&
               contains("example.com") && contains("/file") && !contains("GET /file HTTP/1.1"));
        if(i==CHALLENGE){assert(r.level==D2K_VER_CHALLENGE && r.status==403);continue;}
        if(i==DENIED){assert(r.level==D2K_VER_DENIED && r.status==451);continue;}
        if(i==WRONG_RANGE || i==SHORT || i==MISSING_END || i==OVER || i==RST || i==BAD_FRAME){
            assert(r.level!=D2K_VER_APPLICATION && !r.handshake_proof);
            if(i==BAD_FRAME || i==RST)assert(r.unsupported && !r.body_framing_valid);
            if(i==SHORT)assert(r.body_bytes==4 && r.body_expected==5 && !r.body_complete);
            continue;
        }
        assert(r.level==D2K_VER_APPLICATION && r.body_complete && r.body_bytes==5);
        if(i==OK)assert(r.status==206 && r.has_content_range && contains("bytes=0-4"));
        if(i==GZIP)assert(r.body_encoding==1 && contains("gzip"));
        if(i==REPEAT || i==REUSE)assert(r.budget==D2K_BUDGET_PASSED && r.budget_requests==2);
        if(i==REUSE_DENIED)assert(r.budget==D2K_BUDGET_NOT_APPLICABLE && r.budget_requests==2);
    }
    d2k_verify_budget_set(0);d2k_verify_packets_hook=old;
    h2_mode=bad_name=0;
    d2k_verify_https_form_set(NULL,0,NULL,0);
    puts("HTTPS client form: ALPN, HTTP/2 framing, metadata, range, budget and negative cases pass");
}

int fixture_eof(const d2k_tls *t){(void)t;return raw_close==1;}
long fixture_read_tls(d2k_tls *t,uint8_t *buf,size_t cap,int wait,char *err,size_t errcap) {
    (void)wait;(void)err;(void)errcap;assert(t==(d2k_tls *)&token);
    if(h2_mode) {
        size_t count=nrx-position;
        if(count>cap)count=cap;
        if(count>7)count=7;
        memcpy(buf,h2rx+position,count);position+=count;return (long)count;
    }
    if (raw_close) return -1;
    size_t left=strlen(response)-position;if(left>cap)left=cap;if(left>7)left=7;
    memcpy(buf,response+position,left);position+=left;return (long)left;
}
int fixture_write_tls(d2k_tls *t,const uint8_t *buf,size_t n,char *err,size_t cap) {
    (void)err;(void)cap;assert(t==(d2k_tls *)&token && n<sizeof request);
    if(h2_mode){assert(ntx+n<=sizeof h2tx);memcpy(h2tx+ntx,buf,n);ntx+=n;return 0;}
    memcpy(request,buf,n);request[n]=0;return 0;
}
void fixture_free_tls(d2k_tls *t){assert(t==(d2k_tls *)&token);freed++;}
int fixture_peer_name(const d2k_tls *t){(void)t;return !bad_name;}
uint16_t fixture_version(const d2k_tls *t){(void)t;return 0x0304;}
uint64_t fixture_wire_bytes(const d2k_tls *t){(void)t;return 100+position;}
uint8_t fixture_alert(const d2k_tls *t){(void)t;return alert;}
uint32_t fixture_record_missing(const d2k_tls *t){(void)t;return 0;}
static long unused_read(void *ctx,uint8_t *buf,size_t n,int wait,char *err,size_t cap) {
    (void)ctx;(void)buf;(void)n;(void)wait;(void)err;(void)cap;assert(0);return -1;
}
static int unused_write(void *ctx,const uint8_t *buf,size_t n,char *err,size_t cap) {
    (void)ctx;(void)buf;(void)n;(void)err;(void)cap;assert(0);return -1;
}
int main(void) {
    client_settings_offer();
    d2k_tls_io io={NULL,unused_read,unused_write};
    d2k_tls_probe_seed *seed=d2k_tls_probe_seed_new();assert(seed);
    expected_io=&io;expected_seed=seed;
    response="HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    d2k_ver_result r=d2k_verify_https_probe_io(&io,seed,"example.com","/file",100,1200,0);
    assert(r.level==D2K_VER_APPLICATION && r.status==200 && r.body_complete && r.body_bytes==5);
    assert(r.fd==-1 && r.name_ok==1 && r.negotiated_tls==0x0304);
    assert(r.rx_tls_wire_bytes==strlen(response) && connections==1 && freed==1);
    assert(strstr(request,"GET /file HTTP/1.1\r\n") && strstr(request,"Accept-Encoding: identity"));
    response="HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort";position=0;
    r=d2k_verify_https_probe_io(&io,seed,"example.com","/file",100,1200,1);
    assert(r.level==D2K_VER_HANDSHAKE && !r.body_complete && r.body_expected==50 && r.body_bytes==5);
    assert(strstr(request,"Accept-Encoding: gzip") && freed==2);
    response="HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n";position=0;
    r=d2k_verify_https_probe_io(&io,seed,"example.com","/file",100,1200,0);
    assert(r.level==D2K_VER_APPLICATION && r.body_complete && r.body_bytes==2 && freed==3);
    fail_tls=1;
    r=d2k_verify_https_probe_io(&io,seed,"example.com","/file",100,1200,0);
    assert(r.level==D2K_VER_TRANSPORT && r.name_ok==-1 && !r.body_complete && freed==3);
    int before=connections;
    r=d2k_verify_https_probe_io(&io,NULL,"example.com","/file",100,1200,0);
    assert(r.local_refusal && connections==before);
    fail_tls=0;position=0;observed_events=0;
    response="HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    r=d2k_verify_https_observe_io(&io,seed,"example.com","/file",100,1200,0,observe_https,&token);
    assert(r.body_complete && observed_events==3);
    position=0;observed_events=0;reject_observation=1;request[0]=0;
    r=d2k_verify_https_observe_io(&io,seed,"example.com","/file",100,1200,0,observe_https,&token);
    assert(r.local_refusal && observed_events==1 && !request[0] && !position);
    for(reject_observation=2;reject_observation<=3;reject_observation++) {
        position=0;observed_events=0;request[0]=0;
        r=d2k_verify_https_observe_io(&io,seed,"example.com","/file",100,1200,0,observe_https,&token);
        assert(r.local_refusal && observed_events==(unsigned)reject_observation && request[0]);
        assert(reject_observation==2?!position:position==strlen(response));
    }
    reject_observation=0;observed_events=0;fail_tls=1;
    r=d2k_verify_https_observe_io(&io,seed,"example.com","/file",100,1200,0,observe_https,&token);
    assert(r.level==D2K_VER_TRANSPORT && !observed_events);
    before=connections;
    r=d2k_verify_https_probe_io(&io,seed,"example.com","/bad\r\npath",100,1200,0);
    assert(r.local_refusal && connections==before);
    r=d2k_verify_https_probe_io(&io,seed,"bad\r\nHost: evil","/file",100,1200,0);
    assert(r.local_refusal && connections==before);
    fail_tls=0;position=0;response="";alert=10;
    r=d2k_verify_https_probe_io(&io,seed,"example.com","/file",100,1200,0);
    assert(r.rx_tls_alert==10 && !r.status && r.http_request_sent);
    /* A partial anti-bot page has a status and an exact transfer boundary.
       Do not let its size masquerade as the requested object's progress. */
    alert=0;
    static const unsigned sizes[][2]={{3251,5164},{3252,5273},{5013,5013}};
    for(size_t i=0;i<sizeof sizes/sizeof sizes[0];i++) {
        char buf[5600],progress[48];
        unsigned got=sizes[i][0],len=sizes[i][1];
        int h=snprintf(buf,sizeof buf,"HTTP/1.1 403 Forbidden\r\n"
            "Cf-Mitigated: challenge\r\nContent-Length: %u\r\n\r\n",len);
        assert(h>0 && h+got<sizeof buf);
        memset(buf+h,'x',got); buf[h+got]=0;
        response=buf;position=0;
        r=d2k_verify_https_probe_io(&io,seed,"example.com","/file",100,1200,0);
        assert(r.level==D2K_VER_CHALLENGE && r.cloudflare_challenge && r.status==403);
        assert(r.body_framing_valid && r.body_has_length && r.body_complete==(got==len));
        assert(r.body_bytes==got && r.body_expected==len && !r.local_limit);
        snprintf(progress,sizeof progress,"%u/%u",got,len);
        assert(strstr(r.reason,progress));
    }
    assert(!r.header_eof);
    response="HTTP/1.1 200 OK\r\nContent-Len";position=0;
    r=d2k_verify_https_probe_io(&io,seed,"example.com","/file",100,1200,0);
    assert(!r.status && r.http_request_sent && r.header_eof);
    raw_close=1;response="";position=0;
    r=d2k_verify_https_probe_io(&io,seed,"example.com","/file",100,1200,0);
    assert(!r.status && r.http_request_sent && r.header_eof);
    raw_close=2;
    r=d2k_verify_https_probe_io(&io,seed,"example.com","/file",100,1200,0);
    assert(!r.status && r.http_request_sent && !r.header_eof);
    d2k_tls_probe_seed_free(seed);
    https_h2_cases();
    puts("owned HTTPS: complete/fractured/chunked HTTP, handshake failure, identity and input refusal pass");
    return 0;
}
