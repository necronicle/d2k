/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* Ordinary HTTPS after ALPN h2. Sequential streams on the same connection,
   including redirects and the existing packet-budget check. Shared TLS
   frame I/O with DoH, shared response policy with HTTP/1.1. */

/* Canonical HPACK codes, RFC 7541 Appendix B. The EOS symbol is never
   emitted. A terminal run of up to seven 1 bits is padding. */
static const struct { uint32_t first; uint16_t start,count; } hp_codes[31]={
    [5]={0x0,0,10},
    [6]={0x14,10,26},
    [7]={0x5c,36,32},
    [8]={0xf8,68,6},
    [10]={0x3f8,74,5},
    [11]={0x7fa,79,3},
    [12]={0xffa,82,2},
    [13]={0x1ff8,84,6},
    [14]={0x3ffc,90,2},
    [15]={0x7ffc,92,3},
    [19]={0x7fff0,95,3},
    [20]={0xfffe6,98,8},
    [21]={0x1fffdc,106,13},
    [22]={0x3fffd2,119,26},
    [23]={0x7fffd8,145,29},
    [24]={0xffffea,174,12},
    [25]={0x1ffffec,186,4},
    [26]={0x3ffffe0,190,15},
    [27]={0x7ffffde,205,19},
    [28]={0xfffffe2,224,29},
    [30]={0x3ffffffc,253,3},
};
static const uint8_t hp_symbols[256]={
    48,49,50,97,99,101,105,111,115,116,32,37,45,46,47,51,
    52,53,54,55,56,57,61,65,95,98,100,102,103,104,108,109,
    110,112,114,117,58,66,67,68,69,70,71,72,73,74,75,76,
    77,78,79,80,81,82,83,84,85,86,87,89,106,107,113,118,
    119,120,121,122,38,42,44,59,88,90,33,34,40,41,63,39,
    43,124,35,62,0,36,64,91,93,126,94,125,60,96,123,92,
    195,208,128,130,131,162,184,194,224,226,153,161,167,172,176,177,
    179,209,216,217,227,229,230,129,132,133,134,136,146,154,156,160,
    163,164,169,170,173,178,181,185,186,187,189,190,196,198,228,232,
    233,1,135,137,138,139,140,141,143,147,149,150,151,152,155,157,
    158,165,166,168,174,175,180,182,183,188,191,197,231,239,9,142,
    144,145,148,159,171,206,215,225,236,237,199,207,234,235,192,193,
    200,201,202,205,210,213,218,219,238,240,242,243,255,203,204,211,
    212,214,221,222,223,241,244,245,246,247,248,250,251,252,253,254,
    2,3,4,5,6,7,8,11,12,14,15,16,17,18,19,20,
    21,23,24,25,26,27,28,29,30,31,127,220,249,10,13,22,
};
static int hp_string(const uint8_t *b,size_t n,size_t *p,uint8_t *dst,size_t cap,size_t *used) {
    const uint8_t *v;size_t z;int huff;
    if(dh2_string(b,n,p,&v,&z,&huff))return -1;
    if(!huff) {
        if(z>cap)return -2;
        memcpy(dst,v,z);*used=z;return 0;
    }
    unsigned bits=0;uint32_t code=0;
    size_t out=0;
    for(size_t i=0;i<z;i++)for(unsigned mask=128;mask;mask>>=1) {
        code=(code<<1)|!!(v[i]&mask);
        bits++;
        uint32_t off=code-hp_codes[bits].first;
        if(off<hp_codes[bits].count) {
            if(out>=cap)return -2;
            dst[out++]=hp_symbols[hp_codes[bits].start+off];
            code=0;bits=0;
        } else if(bits==30)return -1;
    }
    if(bits>7 || code!=(1u<<bits)-1)return -1;
    *used=out;return 0;
}

/* RFC 7541 Appendix A. Request pseudo-fields (1..7) are not legal here. */
static const char *const hp_name[62]={
    [8]=":status",":status",":status",":status",":status",":status",":status",
    "accept-charset","accept-encoding","accept-language","accept-ranges","accept",
    "access-control-allow-origin","age","allow","authorization","cache-control",
    "content-disposition","content-encoding","content-language","content-length",
    "content-location","content-range","content-type","cookie","date","etag",
    "expect","expires","from","host","if-match","if-modified-since","if-none-match",
    "if-range","if-unmodified-since","last-modified","link","location","max-forwards",
    "proxy-authenticate","proxy-authorization","range","referer","refresh","retry-after",
    "server","set-cookie","strict-transport-security","transfer-encoding","user-agent",
    "vary","via","www-authenticate"
};
static int hp_valid_name(const uint8_t *name,size_t n) {
    if(!n)return 0;
    for(size_t i=0;i<n;i++) {
        unsigned c=name[i];
        if(!(c>='a' && c<='z') && !(c>='0' && c<='9') &&
           (!c || !strchr("!#$%&'*+-.^_`|~",(int)c)))return 0;
    }
    return !span_eq_ascii_ci(name,n,"connection") && !span_eq_ascii_ci(name,n,"upgrade") &&
           !span_eq_ascii_ci(name,n,"keep-alive") && !span_eq_ascii_ci(name,n,"proxy-connection") &&
           !span_eq_ascii_ci(name,n,"transfer-encoding");
}

/* Only an internal representation for read_status_buf. No HTTP/1 bytes
   are put on the wire. The stream, not TLS EOF, delimits the body. */
static int hp_fields(const uint8_t *b,size_t n,uint8_t *out,size_t cap,int trailer,int *status) {
    static const char *const values[]={"200","204","206","304","400","404","500"};
    size_t p=0,z=0;int fields=0;
    *status=0;
    while(p<n) {
        unsigned lead=b[p];uint32_t index;
        int indexed=!!(lead&128),insert=!!(lead&64) && !indexed;
        if((lead&0xe0)==0x20) {
            if(fields || dh2_integer(b,n,&p,5,&index))return -1;
            if(index)return -2; /* SETTINGS_HEADER_TABLE_SIZE = 0 */
            continue;
        }
        if(dh2_integer(b,n,&p,indexed?7:insert?6:4,&index))return -1;
        if(index>=62)return -2;
        if((indexed && !index) || (index && index<8))return -1;
        size_t k=0,v=0;int rc;
        if(index) {
            k=strlen(hp_name[index]);
            if(k>cap-z)return -2;
            memcpy(out+z,hp_name[index],k);
        } else {
            rc=hp_string(b,n,&p,out+z,cap-z,&k);if(rc)return rc;
        }
        int pseudo=k==7 && !memcmp(out+z,":status",7);
        if(pseudo) {
            if(fields || trailer)return -1;
        } else if(!hp_valid_name(out+z,k) || (!trailer && !*status))return -1;
        if(trailer && (span_eq_ascii_ci(out+z,k,"content-length") ||
                       span_eq_ascii_ci(out+z,k,"content-encoding") ||
                       span_eq_ascii_ci(out+z,k,"content-range")))return -1;
        fields=1;
        z+=k;
        if(cap-z<4)return -2;
        out[z++]=':';out[z++]=' ';
        if(indexed) {
            const char *literal=pseudo?values[index-8]:index==16?"gzip, deflate":"";
            v=strlen(literal);
            if(v>cap-z)return -2;
            memcpy(out+z,literal,v);
        } else {
            rc=hp_string(b,n,&p,out+z,cap-z,&v);if(rc)return rc;
        }
        for(size_t i=0;i<v;i++)
            if((out[z+i]<32 && out[z+i]!='\t') || out[z+i]==127)return -1;
        if(pseudo) {
            if(v!=3 || out[z]<'1' || out[z]>'5' || out[z+1]<'0' || out[z+1]>'9' ||
               out[z+2]<'0' || out[z+2]>'9')return -1;
            *status=(out[z]-'0')*100+(out[z+1]-'0')*10+out[z+2]-'0';
            if(*status==101)return -1;
            if(cap<15)return -2;
            /* ":status: " and "HTTP/1.1 " have the same length. */
            memcpy(out,"HTTP/1.1 ",9);z+=v;out[z++]=' ';
        } else z+=v;
        if(cap-z<2)return -2;
        out[z++]='\r';out[z++]='\n';
    }
    if(!trailer && !*status)return -1;
    if(cap-z<2)return -2;
    out[z++]='\r';out[z++]='\n';
    return (int)z;
}

typedef struct {
    doh_h2_io io;
    uint8_t *block;
    size_t capacity,left,pad;
    uint32_t stream,credit;
    int settings,final,ended,goaway,invalid,local;
} page_h2;

static int page_h2_block(uint8_t *b,size_t cap,const char *host,const char *path,
                         const char *encoding,int range) {
    if(strlen(host)>255 || strlen(path)>=1024 || strlen(encoding)>32 || cap<1500)return -1;
    size_t n=0;
    b[n++]=0x82;b[n++]=0x87; /* GET, https */
    b[n++]=1;n+=dh2_encode_string(b+n,host);
    b[n++]=4;n+=dh2_encode_string(b+n,path);
    b[n++]=15;b[n++]=4;n+=dh2_encode_string(b+n,"*/*");
    b[n++]=15;b[n++]=1;n+=dh2_encode_string(b+n,encoding);
    if(range>0) {
        char span[48];snprintf(span,sizeof span,"bytes=0-%d",range-1);
        b[n++]=15;b[n++]=35;n+=dh2_encode_string(b+n,span);
    }
    return (int)n;
}
static int page_h2_write(void *ctx,const uint8_t *p,size_t n,char *err,size_t cap) {
    page_h2 *h=ctx;
    doh_h2_io *io=&h->io;
    io->end_ms=verify_now_ms()+io->wait_ms;
    if(!h->stream) {
        static const uint8_t preface[]="PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        static const uint8_t settings[]={0,1,0,0,0,0,0,2,0,0,0,0};
        if(io->write(io->session,preface,sizeof preface-1,err,cap) ||
           dh2_frame(io,4,0,0,settings,sizeof settings,err,cap))return -1;
        h->stream=1;
    } else {
        if(!h->ended || h->left || h->pad || h->goaway || h->stream>0x7ffffffd) {
            snprintf(err,cap,"HTTP/2: соединение закрыто или ответ не закончен");return -1;
        }
        h->stream+=2;
    }
    h->ended=h->final=0;
    return dh2_frame(io,1,5,h->stream,p,n,err,cap);
}

static int page_h2_skip(doh_h2_io *io,size_t n,char *err,size_t cap) {
    uint8_t buf[256];
    while(n) {
        size_t k=n<sizeof buf?n:sizeof buf;
        if(dh2_read(io,buf,k,err,cap))return -1;
        n-=k;
    }
    return 0;
}

static uint32_t page_h2_id(const uint8_t *p) {
    return (uint32_t)(p[0]&127)<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3];
}

/* Return a complete header block or the next available fragment of DATA.
   0 means END_STREAM only. A TLS close in a frame is always incomplete. */
static long page_h2_read(void *ctx,uint8_t *out,size_t size,int wait_ms,char *err,size_t cap) {
    page_h2 *h=ctx;doh_h2_io *io=&h->io;
    size_t used=0;
    int continuation=0,header_end=0;
    int64_t limit=verify_now_ms()+wait_ms;
    if(io->end_ms>limit)io->end_ms=limit;
    for(;;) {
        if(h->left) {
            size_t n=h->left<size?h->left:size;
            if(!n)goto local;
            size_t first=(io->pos==io->len);
            if(first && dh2_read(io,out,1,err,cap))return -1;
            size_t take=io->len-io->pos;
            if(take>n-first)take=n-first;
            memcpy(out+first,io->buf+io->pos,take);io->pos+=take;
            h->left-=first+take;
            return (long)(first+take);
        }
        if(h->pad) {
            if(page_h2_skip(io,h->pad,err,cap))return -1;
            h->pad=0;
        }
        if(h->credit>=32768) {
            uint8_t inc[]={0,0,(uint8_t)(h->credit>>8),(uint8_t)h->credit};
            if(dh2_frame(io,8,0,0,inc,4,err,cap) ||
               (!h->ended && dh2_frame(io,8,0,h->stream,inc,4,err,cap)))return -1;
            h->credit=0;
        }
        if(h->ended)return 0;
        uint8_t head[9];
        if(dh2_read(io,head,9,err,cap))return -1;
        size_t n=(size_t)head[0]<<16|(size_t)head[1]<<8|head[2];
        uint32_t id=page_h2_id(head+5);
        unsigned type=head[3],flags=head[4];
        if(n>16384 || (continuation && type!=9) || (!h->settings && (type!=4 || (flags&1))))goto invalid;
        if(type==4) {
            if(id || n%6 || ((flags&1) && n))goto invalid;
            h->settings=1;
            if(page_h2_skip(io,n,err,cap))return -1;
            if(!(flags&1) && dh2_frame(io,4,1,0,NULL,0,err,cap))return -1;
            continue;
        }
        if(type==6) {
            uint8_t opaque[8];
            if(id || n!=8)goto invalid;
            if(dh2_read(io,opaque,8,err,cap) ||
               (!(flags&1) && dh2_frame(io,6,1,0,opaque,8,err,cap)))return -1;
            continue;
        }
        if(type==7) {
            uint8_t code[8];if(id || n<8)goto invalid;
            if(dh2_read(io,code,8,err,cap) || page_h2_skip(io,n-8,err,cap))return -1;
            h->goaway=1;
            if(page_h2_id(code)<h->stream || memcmp(code+4,"\0\0\0\0",4))goto invalid;
            continue;
        }
        if(type==2 || type==8 || type>9) {
            if((type==2 && (!id || n!=5)) || (type==8 && n!=4))goto invalid;
            if(page_h2_skip(io,n,err,cap))return -1;
            continue;
        }
        if(id!=h->stream || (type!=0 && type!=1 && type!=9))goto invalid;
        size_t wire=n,pad=0;
        if(type!=9 && (flags&8)) {
            uint8_t k;
            if(!n)goto invalid;
            if(dh2_read(io,&k,1,err,cap))return -1;
            pad=k;if(pad>--n)goto invalid;n-=pad;
        }
        if(type==0) {
            if(!h->final)goto invalid;
            h->credit+=(uint32_t)wire;
            h->left=n;h->pad=pad;h->ended=flags&1;
            continue;
        }
        if(type==1) {
            header_end=flags&1;
            if(flags&32) {
                if(n<5)goto invalid;
                if(page_h2_skip(io,5,err,cap))return -1;
                n-=5;
            }
        } else if(!continuation)goto invalid;
        if(n>D2K_VERIFY_HEADER_LIMIT-used)goto local;
        if(used+n>h->capacity) {
            size_t want=used+n;
            uint8_t *larger=realloc(h->block,want);
            if(!larger)goto local;
            h->block=larger;h->capacity=want;
        }
        if((n && dh2_read(io,h->block+used,n,err,cap)) || page_h2_skip(io,pad,err,cap))return -1;
        used+=n;
        continuation=!(flags&4);
        if(continuation)continue;
        int status=0;
        int z=hp_fields(h->block,used,out,size,h->final,&status);
        if(z==-2)goto local;
        if(z<0)goto invalid;
        if(h->final) {
            if(!header_end)goto invalid;
            h->ended=1;return 0;
        }
        if(status<200) {
            if(header_end)goto invalid;
            used=0;continue;
        }
        h->ended=header_end;h->final=1;
        return z;
    }
invalid:
    h->invalid=1;
    snprintf(err,cap,"HTTP/2: закрытый поток или некорректный кадр/заголовок");
    return -1;
local:
    h->local=1;
    snprintf(err,cap,"HTTP/2: предел разбора заголовков HPACK");
    return -1;
}
