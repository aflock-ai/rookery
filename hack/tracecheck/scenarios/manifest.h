/* tracecheck manifest emitter (schema v1, HARNESS-tbharn.md §2). Single header, libc only.
 *
 * The program records every access it makes with the sha256 of the bytes it read (or of the file content it
 * left). Children write `$TRACECHECK_MANIFEST.<id>` fragments; the root writes `$TRACECHECK_MANIFEST`; the runner
 * merges, verifies the nonce, and applies the HMAC (manifest.py). pid and every NSpid level come from
 * /proc/self/status so the scorer can match either host or namespace pids.
 */
#ifndef TRACECHECK_MANIFEST_H
#define TRACECHECK_MANIFEST_H
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---- sha256 (public domain style, compact) ---- */
typedef struct { uint32_t h[8]; uint64_t len; unsigned char buf[64]; size_t n; } sha256_t;
static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
    0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
    0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
    0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define ROR(x,n) (((x)>>(n))|((x)<<(32-(n))))
static void sha256_init(sha256_t *s){ static const uint32_t h0[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19}; memcpy(s->h,h0,32); s->len=0; s->n=0; }
static void sha256_block(sha256_t *s, const unsigned char *p){
    uint32_t w[64],a,b,c,d,e,f,g,h,t1,t2; int i;
    for(i=0;i<16;i++) w[i]=(uint32_t)p[4*i]<<24|(uint32_t)p[4*i+1]<<16|(uint32_t)p[4*i+2]<<8|p[4*i+3];
    for(;i<64;i++){ uint32_t s0=ROR(w[i-15],7)^ROR(w[i-15],18)^(w[i-15]>>3), s1=ROR(w[i-2],17)^ROR(w[i-2],19)^(w[i-2]>>10); w[i]=w[i-16]+s0+w[i-7]+s1; }
    a=s->h[0];b=s->h[1];c=s->h[2];d=s->h[3];e=s->h[4];f=s->h[5];g=s->h[6];h=s->h[7];
    for(i=0;i<64;i++){ t1=h+(ROR(e,6)^ROR(e,11)^ROR(e,25))+((e&f)^(~e&g))+K256[i]+w[i]; t2=(ROR(a,2)^ROR(a,13)^ROR(a,22))+((a&b)^(a&c)^(b&c)); h=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2; }
    s->h[0]+=a;s->h[1]+=b;s->h[2]+=c;s->h[3]+=d;s->h[4]+=e;s->h[5]+=f;s->h[6]+=g;s->h[7]+=h;
}
static void sha256_update(sha256_t *s, const void *data, size_t len){
    const unsigned char *p=data; s->len+=len;
    while(len){ size_t k=64-s->n; if(k>len)k=len; memcpy(s->buf+s->n,p,k); s->n+=k; p+=k; len-=k; if(s->n==64){ sha256_block(s,s->buf); s->n=0; } }
}
static void sha256_final(sha256_t *s, char hex[65]){
    unsigned char out[32]; uint64_t bits=s->len*8; size_t i;
    unsigned char pad=0x80; sha256_update(s,&pad,1); unsigned char z=0; while(s->n!=56) sha256_update(s,&z,1);
    unsigned char lb[8]; for(i=0;i<8;i++) lb[i]=(unsigned char)(bits>>(56-8*i)); sha256_update(s,lb,8);
    for(i=0;i<8;i++){ out[4*i]=s->h[i]>>24; out[4*i+1]=s->h[i]>>16; out[4*i+2]=s->h[i]>>8; out[4*i+3]=s->h[i]; }
    for(i=0;i<32;i++){ sprintf(hex+2*i,"%02x",out[i]); } hex[64]=0;
}
static void sha256_hex(const void *d, size_t n, char hex[65]){ sha256_t s; sha256_init(&s); sha256_update(&s,d,n); sha256_final(&s,hex); }

/* ---- growable string ---- */
typedef struct { char *p; size_t n, cap; } sbuf;
static void sb_put(sbuf *b, const char *s, size_t n){ if(b->n+n+1>b->cap){ b->cap=(b->cap+n+1)*2; b->p=realloc(b->p,b->cap); if(!b->p){perror("realloc");_exit(99);} } memcpy(b->p+b->n,s,n); b->n+=n; b->p[b->n]=0; }
static void sb_str(sbuf *b, const char *s){ sb_put(b,s,strlen(s)); }
static void sb_fmt(sbuf *b, const char *fmt, ...){ char tmp[4096]; va_list ap; va_start(ap,fmt); int n=vsnprintf(tmp,sizeof tmp,fmt,ap); va_end(ap); if(n<0)n=0; if((size_t)n>=sizeof tmp)n=sizeof tmp-1; sb_put(b,tmp,(size_t)n); }
/* JSON string with every non-printable / non-ASCII byte escaped as \u00XX (so non-UTF-8 names round-trip byte-exact). */
static void sb_json(sbuf *b, const char *s){ sb_put(b,"\"",1); for(const unsigned char *p=(const unsigned char*)s; *p; p++){ if(*p=='"'||*p=='\\'){ char e[3]={'\\',(char)*p,0}; sb_str(b,e);} else if(*p<0x20||*p>=0x7f){ sb_fmt(b,"\\u%04x",*p);} else sb_put(b,(const char*)p,1);} sb_put(b,"\"",1); }

/* ---- manifest state ---- */
typedef struct { sbuf procs, accesses; int nprocs, naccesses; const char *family; const char *proc_id; long long seed; } manifest_t;
static manifest_t MF;
static pthread_mutex_t MF_LOCK = PTHREAD_MUTEX_INITIALIZER; /* threads may record accesses concurrently */
static const char *mf_env(const char *k, const char *dflt){ const char *v=getenv(k); return (v&&*v)?v:dflt; }

static void mf_nspid(sbuf *b){
    FILE *f=fopen("/proc/self/status","r"); char line[512]; int wrote=0; sb_str(b,"[");
    if(f){ while(fgets(line,sizeof line,f)){ if(!strncmp(line,"NSpid:",6)){ char *p=line+6; char *tok; while((tok=strtok(p," \t\n"))){ p=NULL; sb_fmt(b,"%s%s",wrote?",":"",tok); wrote=1; } break; } } fclose(f); }
    if(!wrote){ sb_fmt(b,"%d",(int)getpid()); } sb_str(b,"]");
}
static void mf_exe(sbuf *b){ char buf[4096]; ssize_t n=readlink("/proc/self/exe",buf,sizeof buf-1); if(n<0)n=0; buf[n]=0; sb_json(b,buf); }

/* Declare the calling process. parent is the proc id of the parent ("" for the root). */
static void mf_proc(const char *id, const char *parent, const char *kind){
    sbuf *b=&MF.procs; if(MF.nprocs++) sb_str(b,",");
    sb_str(b,"{\"id\":"); sb_json(b,id); sb_fmt(b,",\"pid\":%d,\"nspid\":",(int)getpid()); mf_nspid(b);
    sb_str(b,",\"parent\":"); if(parent&&*parent) sb_json(b,parent); else sb_str(b,"null");
    sb_str(b,",\"kind\":"); sb_json(b,kind); sb_str(b,",\"exe\":"); mf_exe(b);
    char comm[64]="?"; FILE *f=fopen("/proc/self/comm","r"); if(f){ if(fgets(comm,sizeof comm,f)){ comm[strcspn(comm,"\n")]=0; } fclose(f);} sb_str(b,",\"comm\":"); sb_json(b,comm); sb_str(b,"}");
    MF.proc_id=id;
}
/* Record one access. digest: 64-hex or NULL. extra: NULL or a JSON fragment like "\"from\":\"/x\"" appended as-is. */
static void mf_access_x(const char *proc, const char *op, const char *path, const char *digest, const char *expect, const char *dimension, const char *gap_kinds_json, const char *note, const char *extra){
    sbuf *b=&MF.accesses; struct stat st; long long ino=-1, dev=-1, size=-1; if(stat(path,&st)==0){ ino=(long long)st.st_ino; dev=(long long)st.st_dev; size=(long long)st.st_size; }
    pthread_mutex_lock(&MF_LOCK);
    if(MF.naccesses++) sb_str(b,",");
    sb_str(b,"{\"proc\":"); sb_json(b,proc); sb_str(b,",\"op\":"); sb_json(b,op); sb_str(b,",\"path\":"); sb_json(b,path);
    sb_fmt(b,",\"ino\":%lld,\"dev\":%lld,\"size\":%lld,\"digest\":",ino,dev,size); if(digest) sb_json(b,digest); else sb_str(b,"null");
    sb_str(b,",\"expect\":"); sb_json(b,expect); sb_str(b,",\"dimension\":"); sb_json(b,dimension?dimension:"files");
    sb_fmt(b,",\"gap_kinds\":%s,\"note\":",gap_kinds_json?gap_kinds_json:"[]"); sb_json(b,note?note:"");
    if(extra&&*extra){ sb_str(b,","); sb_str(b,extra); } sb_str(b,"}");
    pthread_mutex_unlock(&MF_LOCK);
}
static void mf_access(const char *op, const char *path, const char *digest, const char *expect, const char *note){ mf_access_x(MF.proc_id,op,path,digest,expect,"files","[]",note,NULL); }

/* Write the manifest. For the root: full document (params is a JSON object text). For a child: a fragment to
 * `$TRACECHECK_MANIFEST.<id>`. */
/* The manifest path. There is no default: the writer renames a temporary file over it, which must never be a device or
 * a shared path such as /dev/stdout; a scenario run without one writes nothing and exits 2. */
static const char *mf_out(void){ const char *v=getenv("TRACECHECK_MANIFEST"); if(!v||!*v){ fprintf(stderr,"TRACECHECK_MANIFEST must name the manifest file\n"); _exit(2); } return v; }
static void mf_write(int is_root, const char *params_json, const char *expect_run_json){
    const char *out=mf_out(); char path[4096]; sbuf b={0};
    if(is_root){ snprintf(path,sizeof path,"%s",out); sb_fmt(&b,"{\"tracecheck\":1,\"family\":"); sb_json(&b,MF.family?MF.family:"?");
        sb_fmt(&b,",\"seed\":%lld,\"params\":%s,\"nonce\":",MF.seed,params_json?params_json:"{}"); sb_json(&b,mf_env("TRACECHECK_NONCE",""));
        sb_str(&b,",\"procs\":["); sb_str(&b,MF.procs.p?MF.procs.p:""); sb_str(&b,"],\"accesses\":["); sb_str(&b,MF.accesses.p?MF.accesses.p:"");
        sb_str(&b,"],\"expect_run\":"); sb_str(&b,expect_run_json?expect_run_json:"{\"attestation\":\"present\",\"complete_allowed\":true,\"must_report_attach_failure\":false}"); sb_str(&b,",\"hmac\":null}\n"); }
    else { snprintf(path,sizeof path,"%s.%s",out,MF.proc_id); sb_str(&b,"{\"procs\":["); sb_str(&b,MF.procs.p?MF.procs.p:""); sb_str(&b,"],\"accesses\":["); sb_str(&b,MF.accesses.p?MF.accesses.p:""); sb_str(&b,"]}\n"); }
    char tmp[4200]; snprintf(tmp,sizeof tmp,"%s.tmp%d",path,(int)getpid());
    int fd=open(tmp,O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC,0644); if(fd<0){ perror(tmp); _exit(98); }
    size_t off=0; while(off<b.n){ ssize_t w=write(fd,b.p+off,b.n-off); if(w<=0){ perror("write manifest"); _exit(98);} off+=(size_t)w; }
    fsync(fd); close(fd); if(rename(tmp,path)<0){ perror("rename manifest"); _exit(98); }
}

/* ---- PRNG (xorshift64*) ---- */
static uint64_t RNG;
static uint64_t rnd(void){ RNG^=RNG>>12; RNG^=RNG<<25; RNG^=RNG>>27; return RNG*0x2545F4914F6CDD1DULL; }
static long rnd_range(long lo, long hi){ return lo+(long)(rnd()%(uint64_t)(hi-lo+1)); }

/* ---- helpers ---- */
static int read_all_fd(int fd, char hex[65], long long *nbytes){ sha256_t s; sha256_init(&s); char buf[65536]; ssize_t n; long long tot=0; while((n=read(fd,buf,sizeof buf))>0){ sha256_update(&s,buf,(size_t)n); tot+=n; } if(n<0) return -1; sha256_final(&s,hex); if(nbytes)*nbytes=tot; return 0; }
static int hash_path(const char *path, char hex[65]){ int fd=open(path,O_RDONLY|O_CLOEXEC); if(fd<0) return -1; int r=read_all_fd(fd,hex,NULL); close(fd); return r; }
static void fill_random(char *buf, size_t n){ for(size_t i=0;i<n;i++) buf[i]=(char)(rnd()&0xff); }
static int write_file(const char *path, const char *data, size_t n, int flags){ int fd=open(path,O_WRONLY|O_CREAT|flags|O_CLOEXEC,0644); if(fd<0) return -1; size_t off=0; while(off<n){ ssize_t w=write(fd,data+off,n-off); if(w<=0){close(fd);return -1;} off+=(size_t)w; } close(fd); return 0; }
#endif
