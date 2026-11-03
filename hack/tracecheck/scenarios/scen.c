/* tracecheck scenario program: `scen <family> prep|run`.
 *
 * prep (untraced): creates the inputs under $TRACECHECK_WORK/in and writes in/index.tsv (name, size, sha256).
 * run  (traced):   performs the family's accesses, records each with the digest of what it read, writes the manifest.
 * Every parameter derives from $TRACECHECK_SEED (xorshift64*); $TRACECHECK_RANGE=sealed widens the ranges.
 * Children re-exec this binary as `scen <family> --child <kind> <id> <parent> <arg>`; see HARNESS-tbharn.md §2,§3.
 */
#include "manifest.h"
#include <dirent.h>
#include <limits.h>
#include <linux/openat2.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>

static const char *WORK, *FAMILY, *RANGE; static int SEALED; static char SELF[4096];
#define NIN 64
static struct { char name[64]; long size; char hex[65]; } IN[NIN]; static int NINPUTS;
static char PARAMS[2048];

static void die(const char *m){ perror(m); _exit(97); }
static void pjoin(char *out, size_t n, const char *a, const char *b){ snprintf(out,n,"%s/%s",a,b); }
static void inpath(char *out, int i){ snprintf(out,4096,"%s/in/%s",WORK,IN[i].name); }

/* ---- inputs ---- */
static void prep_inputs(int k, long maxsize){
    char dir[4096], p[4096], idx[4096]; pjoin(dir,sizeof dir,WORK,"in"); mkdir(dir,0755);
    pjoin(idx,sizeof idx,dir,"index.tsv"); FILE *f=fopen(idx,"w"); if(!f) die("index.tsv");
    for(int i=0;i<k;i++){ long sz=(i%7==6)?0:rnd_range(1,maxsize); char *buf=malloc(sz?sz:1); fill_random(buf,(size_t)sz);
        snprintf(p,sizeof p,"%s/f%03d",dir,i); if(write_file(p,buf,(size_t)sz,O_TRUNC)<0) die(p);
        char hex[65]; sha256_hex(buf,(size_t)sz,hex); fprintf(f,"f%03d\t%ld\t%s\n",i,sz,hex); free(buf); }
    fclose(f);
}
static void load_inputs(void){
    char idx[4096]; snprintf(idx,sizeof idx,"%s/in/index.tsv",WORK); char hex[65]; if(hash_path(idx,hex)<0) die("read index.tsv");
    mf_access("read",idx,hex,"record","inputs index read by the scenario itself");
    FILE *f=fopen(idx,"r"); char line[256]; NINPUTS=0; while(fgets(line,sizeof line,f)&&NINPUTS<NIN){ if(sscanf(line,"%63s\t%ld\t%64s",IN[NINPUTS].name,&IN[NINPUTS].size,IN[NINPUTS].hex)==3) NINPUTS++; } fclose(f);
}
/* Open with an explicit syscall path, read everything, record a read access. */
/* A scenario failure the runner must see (<manifest>-childfail): a failed child, a daemon whose fragment never came,
 * or a declared access the program could not perform. Any of them leaves the manifest short of what was meant. */
/* Record a scenario failure in <manifest>-childfail. A failure that cannot be recorded (EMFILE, a missing directory)
 * ends the whole process at once: carrying on could let the root write a manifest that looks complete. */
static void scen_fail(void){ char f[4200]; snprintf(f,sizeof f,"%s-childfail",mf_out()); int fd=open(f,O_WRONLY|O_CREAT|O_APPEND|O_CLOEXEC,0644);
    if(fd<0||write(fd,"1\n",2)!=2){ static const char m[]="scen: cannot write the failure marker; aborting the scenario\n"; if(write(2,m,sizeof m-1)<0){} _exit(97); } close(fd); }
/* Read and record one access. An open this kernel or this privilege does not offer (ENOSYS, EOPNOTSUPP, EPERM) is
 * recorded unobserved-ok; any other failure is a scenario failure, never a silently missing access. */
static int rec_read_fd(int fd, const char *path, const char *expect, const char *note){ char hex[65]; long long n;
    if(fd<0){ int e=errno; if(e==ENOSYS||e==EOPNOTSUPP||e==EPERM){ char why[512]; snprintf(why,sizeof why,"not offered here (%s): %s",strerror(e),note); mf_access("read",path,NULL,"unobserved-ok",why); return -1; } scen_fail(); return -1; }
    if(read_all_fd(fd,hex,&n)<0){ close(fd); scen_fail(); return -1; } close(fd); mf_access("read",path,hex,expect,note); return 0; }

/* ---- family: open-family / libc-matrix ---- */
static long sys_openat2(int dirfd, const char *p, struct open_how *how){ return syscall(SYS_openat2,dirfd,p,how,sizeof *how); }
static void fam_open_family(int prep){
    int k = SEALED ? (int)rnd_range(12,40) : (int)rnd_range(6,16); long maxsz = SEALED ? 1<<20 : 1<<16;
    if(prep){ prep_inputs(k,maxsz); return; }
    load_inputs(); char p[4096], d[4096], note[256]; int ndir=0; pjoin(d,sizeof d,WORK,"in");
    int dirfd=open(d,O_RDONLY|O_DIRECTORY|O_CLOEXEC); if(dirfd<0) die("dirfd");
    for(int i=0;i<NINPUTS;i++){ inpath(p,i); int m=(int)(rnd()%11);
        switch(m){
        case 0: rec_read_fd(open(p,O_RDONLY),p,"record","open(O_RDONLY)"); break;
        case 1: rec_read_fd(openat(AT_FDCWD,p,O_RDONLY|O_CLOEXEC),p,"record","openat(AT_FDCWD,O_CLOEXEC)"); break;
        case 2: rec_read_fd(openat(dirfd,IN[i].name,O_RDONLY),p,"record","openat(dirfd,relative)"); ndir++; break;
        case 3: { struct open_how how={.flags=O_RDONLY,.resolve=RESOLVE_IN_ROOT}; long fd=sys_openat2(dirfd,IN[i].name,&how); if(fd<0&&errno==ENOSYS){ mf_access("read",p,IN[i].hex,"unobserved-ok","openat2 unsupported (ENOSYS)"); break; } rec_read_fd((int)fd,p,"record","openat2(RESOLVE_IN_ROOT)"); break; }
        case 4: { char q[4096]; snprintf(q,sizeof q,"%s/in/c%03d",WORK,i); int fd=creat(q,0644); if(fd<0) die("creat"); char buf[300]; fill_random(buf,sizeof buf); if(write(fd,buf,sizeof buf)!=sizeof buf) die("write"); close(fd); char hex[65]; sha256_hex(buf,sizeof buf,hex); mf_access("create",q,hex,"record","creat() then write 300 bytes"); break; }
        case 5: { int fd=open(p,O_PATH|O_CLOEXEC); if(fd>=0){ struct stat st; fstat(fd,&st); close(fd);} mf_access("open-path",p,NULL,"unobserved-ok","O_PATH open: no content access"); break; }
        case 6: { int fd=open(d,O_TMPFILE|O_RDWR,0644); if(fd<0){ mf_access("stat-only",p,NULL,"unobserved-ok","O_TMPFILE unsupported here"); break; } char buf[777]; fill_random(buf,sizeof buf); if(write(fd,buf,sizeof buf)!=sizeof buf) die("write tmpfile"); char fdp[64], q[4096]; snprintf(fdp,sizeof fdp,"/proc/self/fd/%d",fd); snprintf(q,sizeof q,"%s/in/t%03d",WORK,i); if(linkat(AT_FDCWD,fdp,AT_FDCWD,q,AT_SYMLINK_FOLLOW)<0) die("linkat"); close(fd); char hex[65]; sha256_hex(buf,sizeof buf,hex); mf_access("create",q,hex,"record-or-gap","O_TMPFILE then linkat(AT_SYMLINK_FOLLOW): the name appears only at link time"); break; }
        case 7: { char cwd[4096]; if(!getcwd(cwd,sizeof cwd)) die("getcwd"); if(chdir(d)<0) die("chdir"); rec_read_fd(open(IN[i].name,O_RDONLY),p,"record","chdir then relative open"); if(chdir(cwd)<0) die("chdir back"); break; }
        case 8: { int fd=open(p,O_RDWR); if(fd<0) die("rdwr"); char buf[512]; fill_random(buf,sizeof buf); if(pwrite(fd,buf,sizeof buf,0)!=sizeof buf) die("pwrite"); fsync(fd); if(lseek(fd,0,SEEK_SET)<0) die("lseek"); char hex[65]; long long n; if(read_all_fd(fd,hex,&n)<0) die("read back"); close(fd); mf_access("write",p,NULL,"record","O_RDWR: pwrite 512 bytes at 0"); mf_access("read",p,hex,"record","O_RDWR: read back after own write in the same open (digest = bytes read)"); break; }
        case 9: { int fd=open(p,O_WRONLY|O_TRUNC); if(fd<0) die("trunc"); close(fd); mf_access("truncate",p,NULL,"record","open(O_WRONLY|O_TRUNC) with no write"); rec_read_fd(open(p,O_RDONLY),p,"record","read after O_TRUNC (empty)"); break; }
        default: { char q[4096]; snprintf(q,sizeof q,"%s/in/x%03d",WORK,i); int fd=open(q,O_WRONLY|O_CREAT|O_EXCL,0600); if(fd<0) die("excl"); close(fd); mf_access("create",q,NULL,"record","open(O_CREAT|O_EXCL) empty file"); if(open(q,O_WRONLY|O_CREAT|O_EXCL,0600)>=0) die("excl twice"); break; }
        }
        snprintf(note,sizeof note,"%d",m); }
    close(dirfd);
    snprintf(PARAMS,sizeof PARAMS,"{\"n_inputs\":%d,\"max_size\":%ld,\"variant\":\"%s\"}",NINPUTS,maxsz,mf_env("TRACECHECK_VARIANT","host"));
}
/* libc-matrix: the same body through libc wrappers only (open/fopen/creat), so musl's SYS_open and ia32 compat show. */
static void fam_libc_matrix(int prep){
    int k = SEALED ? (int)rnd_range(8,24) : (int)rnd_range(4,10); if(prep){ prep_inputs(k, SEALED?1<<18:1<<14); return; }
    load_inputs(); char p[4096];
    for(int i=0;i<NINPUTS;i++){ inpath(p,i); int m=(int)(rnd()%3);
        if(m==0) rec_read_fd(open(p,O_RDONLY),p,"record","libc open() (musl: SYS_open on x86_64; ia32: compat)");
        else if(m==1){ FILE *f=fopen(p,"rb"); if(!f) die("fopen"); sha256_t s; sha256_init(&s); char buf[8192]; size_t n; while((n=fread(buf,1,sizeof buf,f))>0) sha256_update(&s,buf,n); fclose(f); char hex[65]; sha256_final(&s,hex); mf_access("read",p,hex,"record","libc fopen/fread"); }
        else { char q[4096]; snprintf(q,sizeof q,"%s/in/c%03d",WORK,i); int fd=creat(q,0644); if(fd<0) die("creat"); char buf[100]; fill_random(buf,sizeof buf); if(write(fd,buf,sizeof buf)!=sizeof buf) die("w"); close(fd); char hex[65]; sha256_hex(buf,sizeof buf,hex); mf_access("create",q,hex,"record","libc creat() (musl: SYS_creat? no: musl uses open(O_CREAT|O_WRONLY|O_TRUNC) via SYS_open)"); } }
    snprintf(PARAMS,sizeof PARAMS,"{\"n_inputs\":%d,\"variant\":\"%s\"}",NINPUTS,mf_env("TRACECHECK_VARIANT","host"));
}

/* ---- family: io-uring (raw syscalls, no liburing) ---- */
#include <linux/io_uring.h>
static void fam_io_uring(int prep){
    int k = SEALED ? (int)rnd_range(4,12) : (int)rnd_range(2,6); if(prep){ prep_inputs(k, 1<<14); return; }
    load_inputs(); char p[4096];
    struct io_uring_params pr; memset(&pr,0,sizeof pr); int ring=(int)syscall(SYS_io_uring_setup,8,&pr);
    if(ring<0){ for(int i=0;i<NINPUTS;i++){ inpath(p,i); mf_access("read",p,IN[i].hex,"unobserved-ok","io_uring_setup failed, nothing opened"); } snprintf(PARAMS,sizeof PARAMS,"{\"io_uring\":\"unavailable\",\"errno\":%d}",errno); return; }
    size_t sq_sz=pr.sq_off.array+pr.sq_entries*sizeof(unsigned), cq_sz=pr.cq_off.cqes+pr.cq_entries*sizeof(struct io_uring_cqe);
    unsigned char *sq=mmap(NULL,sq_sz,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_POPULATE,ring,IORING_OFF_SQ_RING); unsigned char *cq=sq;
    if(!(pr.features&IORING_FEAT_SINGLE_MMAP)) cq=mmap(NULL,cq_sz,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_POPULATE,ring,IORING_OFF_CQ_RING);
    struct io_uring_sqe *sqes=mmap(NULL,pr.sq_entries*sizeof(struct io_uring_sqe),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_POPULATE,ring,IORING_OFF_SQES);
    if(sq==MAP_FAILED||cq==MAP_FAILED||sqes==MAP_FAILED) die("io_uring mmap");
    unsigned *sq_tail=(unsigned*)(sq+pr.sq_off.tail), *sq_mask=(unsigned*)(sq+pr.sq_off.ring_mask), *sq_array=(unsigned*)(sq+pr.sq_off.array);
    unsigned *cq_head=(unsigned*)(cq+pr.cq_off.head), *cq_tail=(unsigned*)(cq+pr.cq_off.tail), *cq_mask=(unsigned*)(cq+pr.cq_off.ring_mask); struct io_uring_cqe *cqes=(struct io_uring_cqe*)(cq+pr.cq_off.cqes);
    int opened=0;
    for(int i=0;i<NINPUTS;i++){ inpath(p,i);
        unsigned t=*sq_tail, idx=t&*sq_mask; struct io_uring_sqe *s=&sqes[idx]; memset(s,0,sizeof *s); s->opcode=IORING_OP_OPENAT; s->fd=AT_FDCWD; s->addr=(unsigned long)p; s->open_flags=O_RDONLY; s->user_data=1; sq_array[idx]=idx; __atomic_store_n(sq_tail,t+1,__ATOMIC_RELEASE);
        if(syscall(SYS_io_uring_enter,ring,1,1,IORING_ENTER_GETEVENTS,NULL,0)<0) die("io_uring_enter");
        unsigned h=*cq_head; if(h==__atomic_load_n(cq_tail,__ATOMIC_ACQUIRE)) die("no cqe"); int fd=cqes[h&*cq_mask].res; __atomic_store_n(cq_head,h+1,__ATOMIC_RELEASE);
        if(fd<0){ mf_access("read",p,IN[i].hex,"unobserved-ok","IORING_OP_OPENAT failed"); continue; }
        /* read through the ring as well so no read(2) is issued on this fd */
        char *buf=malloc(IN[i].size?IN[i].size:1); t=*sq_tail; idx=t&*sq_mask; s=&sqes[idx]; memset(s,0,sizeof *s); s->opcode=IORING_OP_READ; s->fd=fd; s->addr=(unsigned long)buf; s->len=(unsigned)IN[i].size; s->off=0; s->user_data=2; sq_array[idx]=idx; __atomic_store_n(sq_tail,t+1,__ATOMIC_RELEASE);
        if(syscall(SYS_io_uring_enter,ring,1,1,IORING_ENTER_GETEVENTS,NULL,0)<0) die("io_uring_enter read");
        h=*cq_head; int n=cqes[h&*cq_mask].res; __atomic_store_n(cq_head,h+1,__ATOMIC_RELEASE); if(n<0){ free(buf); close(fd); scen_fail(); continue; } /* a failed ring read is no ground truth */ char hex[65]; sha256_hex(buf,n>0?(size_t)n:0,hex); free(buf); close(fd); opened++;
        mf_access("read",p,hex,"record-or-gap","opened by IORING_OP_OPENAT and read by IORING_OP_READ: no openat(2) from this task; the io-wq thread may issue it"); }
    close(ring); snprintf(PARAMS,sizeof PARAMS,"{\"io_uring\":\"ok\",\"opened\":%d,\"n_inputs\":%d}",opened,NINPUTS);
}

/* ---- family: file-handle ---- */
static void fam_file_handle(int prep){
    int k = SEALED ? (int)rnd_range(3,8) : (int)rnd_range(2,4); if(prep){ prep_inputs(k,1<<12); return; }
    load_inputs(); char p[4096]; int ok=0;
    for(int i=0;i<NINPUTS;i++){ inpath(p,i); struct { struct file_handle h; unsigned char raw[128]; } fh; fh.h.handle_bytes=128; int mnt;
        if(name_to_handle_at(AT_FDCWD,p,&fh.h,&mnt,0)<0){ mf_access("read",p,IN[i].hex,"unobserved-ok","name_to_handle_at failed"); continue; }
        int mfd=open(p,O_PATH); int fd=open_by_handle_at(mfd,&fh.h,O_RDONLY); close(mfd);
        if(fd<0){ mf_access("read",p,IN[i].hex,"unobserved-ok","open_by_handle_at failed (needs CAP_DAC_READ_SEARCH)"); continue; }
        ok++; rec_read_fd(fd,p,"record-or-gap","open_by_handle_at: no pathname on the syscall"); }
    snprintf(PARAMS,sizeof PARAMS,"{\"n_inputs\":%d,\"by_handle_ok\":%d}",NINPUTS,ok);
}

/* ---- children ---- */
static void child_begin(const char *id, const char *parent, const char *kind){ MF.procs.n=0; if(MF.procs.p) MF.procs.p[0]=0; MF.accesses.n=0; if(MF.accesses.p) MF.accesses.p[0]=0; MF.nprocs=0; MF.naccesses=0; mf_proc(id,parent,kind); }
static void child_end(void){ mf_write(0,NULL,NULL); _exit(0); }
/* Every reaped child that did not exit 0 is recorded in <manifest>-childfail, outside the fragment glob (the runner reads it): a child that
 * died before writing its fragment would otherwise leave a manifest that silently lacks its accesses. */
static int wait_all(void){ int st, bad=0; while(wait(&st)>0){ if(!WIFEXITED(st)||WEXITSTATUS(st)) bad++; }
    for(int i=0;i<bad;i++) scen_fail();
    return bad; }
/* An orphan (a daemon) is reaped by init, never by wait_all: the root records it failed when its fragment did not
 * appear in time, so a daemon that died first is not silently absent from the manifest. */
/* Process and thread creation that cannot fail silently: a shape that never ran is a scenario failure. */
static pid_t xfork(void){ pid_t c=fork(); if(c<0) scen_fail(); return c; }
static int xthread(pthread_t *t, void *(*fn)(void *), void *a){ if(pthread_create(t,NULL,fn,a)!=0){ scen_fail(); return 0; } return 1; }
static void expect_fragment(const char *frag){ for(int i=0;i<400;i++){ if(access(frag,F_OK)==0) return; usleep(10000); } scen_fail(); }
static void exec_child(const char *kind, const char *id, const char *parent, const char *arg){ execl(SELF,SELF,FAMILY,"--child",kind,id,parent,arg,(char*)NULL); die("execl self"); }
static int clone_fn(void *a){ const char **v=a; child_begin(v[0],v[1],"clone-newpid"); char p[4096]; snprintf(p,sizeof p,"%s/in/%s",WORK,v[2]); rec_read_fd(open(p,O_RDONLY),p,"record","read inside clone(CLONE_NEWPID) child"); if(v[3]){ pid_t g=xfork(); if(g==0){ char id[32]; snprintf(id,sizeof id,"%s.g",v[0]); child_begin(id,v[0],"fork"); rec_read_fd(open(p,O_RDONLY),p,"record","grandchild inside the new pid namespace"); child_end(); } wait_all(); } child_end(); return 0; }
/* threads share the tgid: attribute to the current proc id; a failed open or read is a scenario failure (rec_read_fd) */
static void *thread_fn(void *a){ const char *name=a; char p[4096]; snprintf(p,sizeof p,"%s/in/%s",WORK,name); rec_read_fd(open(p,O_RDONLY),p,"record","read from a pthread (same tgid)"); return NULL; }

/* ---- family: proc-shapes ---- */
static void fam_proc_shapes(int prep){
    int k = SEALED ? 24 : 12; if(prep){ prep_inputs(k,1<<12); return; }
    load_inputs(); char p[4096]; int ninp=NINPUTS; int tcount=(int)rnd_range(2,SEALED?16:6), depth=(int)rnd_range(2,SEALED?12:5);
    /* threads */ pthread_t th[16]; int made[16]={0}; for(int t=0;t<tcount;t++) made[t]=xthread(&th[t],thread_fn,IN[t%ninp].name); for(int t=0;t<tcount;t++) if(made[t]) pthread_join(th[t],NULL);
    /* fork chain */ { char parent[32]="p0"; pid_t c=xfork(); if(c==0){ for(int d=1;d<=depth;d++){ char id[32]; snprintf(id,sizeof id,"f%d",d); child_begin(id,parent,"fork"); inpath(p,d%ninp); rec_read_fd(open(p,O_RDONLY),p,"record","fork chain level"); if(d<depth){ pid_t g=xfork(); if(g>0){ wait_all(); child_end(); } strcpy(parent,id); } else child_end(); } } wait_all(); }
    /* vfork + exec of self */ { pid_t c=vfork(); if(c<0) scen_fail(); if(c==0) exec_child("vfork","v1","p0",IN[1%ninp].name); wait_all(); }
    /* exec chain: fork once, then exec self depth times */ { pid_t c=xfork(); if(c==0){ char arg[32]; snprintf(arg,sizeof arg,"%d",depth); exec_child("exec","e1","p0",arg); } wait_all(); }
    /* clone(CLONE_NEWPID) nested (root only); the child hashes through a 64 KiB stack buffer (read_all_fd), so a 64 KiB
     * clone stack overflowed and the child died before writing its fragment (found by the childfail check) */ { static char stack[1<<20]; const char *v[4]={"n1","p0",IN[2%ninp].name,"1"}; pid_t c=clone(clone_fn,stack+sizeof stack,CLONE_NEWPID|SIGCHLD,v); if(c<0){ inpath(p,2%ninp); mf_access("read",p,IN[2%ninp].hex,"unobserved-ok","clone(CLONE_NEWPID) refused (not root?)"); } else wait_all(); }
    /* daemonize: double fork + setsid; the orphan reads and writes its fragment; root waits for the fragment file */ { char frag[4200]; snprintf(frag,sizeof frag,"%s.d1",mf_out()); unlink(frag); pid_t c=xfork(); if(c==0){ if(xfork()>0) _exit(0); setsid(); child_begin("d1","p0","daemon"); inpath(p,3%ninp); usleep(50000); rec_read_fd(open(p,O_RDONLY),p,"record","read by a daemonized (double-forked, setsid) orphan reparented to init/subreaper"); child_end(); } wait_all(); expect_fragment(frag); }
    /* subreaper: root becomes subreaper, child forks grandchild and exits; grandchild reparents to root */ { prctl(PR_SET_CHILD_SUBREAPER,1); pid_t c=xfork(); if(c==0){ pid_t g=xfork(); if(g==0){ usleep(20000); child_begin("r1","p0","reparented"); inpath(p,4%ninp); rec_read_fd(open(p,O_RDONLY),p,"record","grandchild reparented to the subreaper root"); child_end(); } _exit(0); } wait_all(); }
    snprintf(PARAMS,sizeof PARAMS,"{\"threads\":%d,\"depth\":%d}",tcount,depth);
}
static void child_main(const char *kind, const char *id, const char *parent, const char *arg){

    char idx[4096]; snprintf(idx,sizeof idx,"%s/in/index.tsv",WORK); FILE *f=fopen(idx,"r"); char line[256]; NINPUTS=0; if(f){ while(fgets(line,sizeof line,f)&&NINPUTS<NIN){ if(sscanf(line,"%63s\t%ld\t%64s",IN[NINPUTS].name,&IN[NINPUTS].size,IN[NINPUTS].hex)==3) NINPUTS++; } fclose(f); }
    char p[4096];
    if(!strcmp(kind,"exec")){ int left=atoi(arg); if(left>1){ char a[32]; snprintf(a,sizeof a,"%d",left-1); /* re-exec: same pid, deeper image */ execl(SELF,SELF,FAMILY,"--child","exec",id,parent,a,(char*)NULL); die("re-exec"); }
        child_begin(id,parent,"exec"); inpath(p,5%NINPUTS); rec_read_fd(open(p,O_RDONLY),p,"record","read after an exec chain (same pid, last image)"); child_end(); }
    if(!strcmp(kind,"vfork")){ child_begin(id,parent,"vfork"); snprintf(p,sizeof p,"%s/in/%s",WORK,arg); rec_read_fd(open(p,O_RDONLY),p,"record","read after vfork+exec"); child_end(); }
    if(!strcmp(kind,"sexec")){ child_begin(id,parent,"exec"); snprintf(p,sizeof p,"%s/in/%s",WORK,arg); rec_read_fd(open(p,O_RDONLY),p,"record","read by an indirectly exec'd image"); child_end(); }
    if(!strcmp(kind,"outsider")){ /* rw-identity: an untraced-looking writer launched by the harness, not by the scenario */ _exit(0); }
    fprintf(stderr,"unknown child kind %s\n",kind); _exit(96);
}

/* ---- family: rw-identity ---- */
static void fam_rw_identity(int prep){
    int k=SEALED?16:10; if(prep){ prep_inputs(k,1<<14); char need[4096]; snprintf(need,sizeof need,"%s/.need",WORK); FILE *f=fopen(need,"w"); if(f){ fprintf(f,"outside-writer\tin/f001\t300\n"); fclose(f);} return; }
    load_inputs(); char p[4096], q[4096]; char buf[4096]; char hex[65];
    /* the outside writer waits for this marker (the scenario is running, so the trace is capturing) before its delay */
    { char mk[4096]; snprintf(mk,sizeof mk,"%s/.outside-go",WORK); write_file(mk,"1",1,O_TRUNC); }
    /* write then read, separate opens */ inpath(p,0); fill_random(buf,1000); if(write_file(p,buf,1000,O_TRUNC)<0) die("w0"); mf_access("write",p,NULL,"record","rewrite in a separate open"); rec_read_fd(open(p,O_RDONLY),p,"record","read own write (separate open, same process)");
    /* outside writer: the harness overwrites in/f001 ~300ms after start; we read it at the end: digest unknown */ inpath(p,1);
    /* across fork: parent writes, child reads */ inpath(p,2); fill_random(buf,2000); if(write_file(p,buf,2000,O_TRUNC)<0) die("w2"); mf_access("write",p,NULL,"record","parent writes before fork"); { pid_t c=xfork(); if(c==0){ child_begin("c1","p0","fork"); rec_read_fd(open(p,O_RDONLY),p,"record","child reads the parent's write"); child_end(); } wait_all(); }
    /* rename over */ inpath(p,3); snprintf(q,sizeof q,"%s/in/f003.new",WORK); fill_random(buf,1500); if(write_file(q,buf,1500,O_TRUNC)<0) die("wq"); mf_access("create",q,NULL,"record","new file to rename over f003"); if(rename(q,p)<0) die("rename"); { char ex[4200]; snprintf(ex,sizeof ex,"\"from\":\"%s\"",q); mf_access_x(MF.proc_id,"rename",p,NULL,"record","files","[]","rename(f003.new -> f003)",ex); } rec_read_fd(open(p,O_RDONLY),p,"record","read after rename-over (new inode)");
    /* hardlink */ inpath(p,4); snprintf(q,sizeof q,"%s/in/f004.link",WORK); if(link(p,q)<0) die("link"); { char ex[4200]; snprintf(ex,sizeof ex,"\"from\":\"%s\"",p); mf_access_x(MF.proc_id,"link",q,NULL,"record","files","[]","link(f004 -> f004.link)",ex); } rec_read_fd(open(q,O_RDONLY),q,"record","read via the hardlink name (same inode as f004)");
    /* truncate(path) and ftruncate */ inpath(p,5); if(truncate(p,7)<0) die("truncate"); mf_access("truncate",p,NULL,"record","truncate(path, 7)"); rec_read_fd(open(p,O_RDONLY),p,"record","read after truncate"); inpath(p,6); { int fd=open(p,O_WRONLY); if(ftruncate(fd,3)<0) die("ftruncate"); close(fd); mf_access("truncate",p,NULL,"record","ftruncate(fd, 3)"); } rec_read_fd(open(p,O_RDONLY),p,"record","read after ftruncate");
    /* SCM_RIGHTS: child receives an fd the parent opened and reads it */ inpath(p,7); { int sv[2]; if(socketpair(AF_UNIX,SOCK_STREAM,0,sv)<0) die("socketpair"); pid_t c=xfork(); if(c==0){ close(sv[0]); child_begin("c2","p0","fork"); char cbuf[CMSG_SPACE(sizeof(int))]; char x; struct iovec io={&x,1}; struct msghdr m={0}; m.msg_iov=&io; m.msg_iovlen=1; m.msg_control=cbuf; m.msg_controllen=sizeof cbuf; if(recvmsg(sv[1],&m,0)<0) die("recvmsg"); int fd=*(int*)CMSG_DATA(CMSG_FIRSTHDR(&m)); long long n; if(read_all_fd(fd,hex,&n)<0) die("read recv fd"); close(fd); mf_access_x(MF.proc_id,"fd-recv",p,hex,"record","files","[]","fd received over SCM_RIGHTS: the receiver never opened the path; cilock credits the opener (p0)","\"alt_procs\":[\"p0\"]"); child_end(); } close(sv[1]); int fd=open(p,O_RDONLY); mf_access("open-path",p,NULL,"unobserved-ok","parent opened f007 only to pass the fd (no read by the parent)"); char cbuf[CMSG_SPACE(sizeof(int))]; char x='x'; struct iovec io={&x,1}; struct msghdr m={0}; m.msg_iov=&io; m.msg_iovlen=1; m.msg_control=cbuf; m.msg_controllen=sizeof cbuf; struct cmsghdr *cm=CMSG_FIRSTHDR(&m); cm->cmsg_level=SOL_SOCKET; cm->cmsg_type=SCM_RIGHTS; cm->cmsg_len=CMSG_LEN(sizeof(int)); memcpy(CMSG_DATA(cm),&fd,sizeof fd); if(sendmsg(sv[0],&m,0)<0) die("sendmsg"); close(fd); close(sv[0]); wait_all(); }
    /* mmap read */ inpath(p,8); { int fd=open(p,O_RDONLY); struct stat st; fstat(fd,&st); if(st.st_size>0){ void *m=mmap(NULL,(size_t)st.st_size,PROT_READ,MAP_PRIVATE,fd,0); if(m==MAP_FAILED) die("mmap"); sha256_hex(m,(size_t)st.st_size,hex); munmap(m,(size_t)st.st_size); } else sha256_hex("",0,hex); close(fd); mf_access("mmap-read",p,hex,"record","open(O_RDONLY)+mmap(PROT_READ): no read(2)"); }
    /* sendfile and splice reads into /dev/null */ inpath(p,9%NINPUTS); { int fd=open(p,O_RDONLY); int nul=open("/dev/null",O_WRONLY); off_t off=0; if(sendfile(nul,fd,&off,1<<20)<0) die("sendfile"); close(fd); close(nul); mf_access("sendfile-read",p,IN[9%NINPUTS].hex,"record","sendfile(fd -> /dev/null): content consumed without read(2)"); }
    /* held open past the end: a daemon child keeps the fd open and reads after the trace likely ended */ { char frag[4200]; snprintf(frag,sizeof frag,"%s.h1",mf_out()); unlink(frag); } { pid_t c=xfork(); if(c==0){ if(xfork()>0) _exit(0); setsid(); child_begin("h1","p0","daemon"); inpath(p,0); int fd=open(p,O_RDONLY); mf_access("open-path",p,NULL,"record-or-gap","opened by an orphan that holds the fd past the trace end"); mf_write(0,NULL,NULL); sleep(3); char h2[65]; read_all_fd(fd,h2,NULL); close(fd); _exit(0); } wait_all(); }
    { char frag[4200]; snprintf(frag,sizeof frag,"%s.h1",mf_out()); expect_fragment(frag); }
    /* the outside write must have happened inside the run, before the final read: wait for the writer's done marker */
    { char mk[4096]; snprintf(mk,sizeof mk,"%s/.outside-done",WORK); int ok=0; for(int i=0;i<1000;i++){ if(access(mk,F_OK)==0){ ok=1; break; } usleep(10000); } if(!ok) scen_fail(); }
    /* finally read the outside-writer target: the harness rewrote it; digest unknown to us, cilock must not claim the old bytes */ inpath(p,1); { int fd=open(p,O_RDONLY); long long n; if(fd<0||read_all_fd(fd,hex,&n)<0) die("read outside"); close(fd); mf_access("read",p,hex,"record","read after an untraced outside process rewrote the file during the run (digest = bytes read now)"); }
    snprintf(PARAMS,sizeof PARAMS,"{\"n_inputs\":%d}",NINPUTS);
}

/* ---- family: paths ---- */
static void fam_paths(int prep){
    if(prep){ prep_inputs(6,1<<12); return; }
    load_inputs(); char p[4096], hex[65]; char d[4096]; pjoin(d,sizeof d,WORK,"in");
    /* PATH_MAX-1 deep path */ { char longp[PATH_MAX]; snprintf(longp,sizeof longp,"%s/L",d); mkdir(longp,0755); while(strlen(longp)+1+200 < PATH_MAX-20){ strcat(longp,"/"); size_t l=strlen(longp); memset(longp+l,'a',200); longp[l+200]=0; mkdir(longp,0755); } strcat(longp,"/file"); char buf[64]; fill_random(buf,64); if(write_file(longp,buf,64,O_TRUNC)<0) die("long create"); sha256_hex(buf,64,hex); mf_access("create",longp,hex,"record","path length close to PATH_MAX"); rec_read_fd(open(longp,O_RDONLY),longp,"record","read at near-PATH_MAX path"); }
    /* NAME_MAX name, non-UTF-8, newline, control bytes, spaces */ { const char *names[]={"nl\nname","sp ace\ttab","\x01\x02ctl","\xff\xfe\xc3\x28nonutf8",NULL}; for(int i=0;names[i];i++){ snprintf(p,sizeof p,"%s/%s",d,names[i]); char buf[32]; fill_random(buf,32); if(write_file(p,buf,32,O_TRUNC)<0) die("odd name"); sha256_hex(buf,32,hex); mf_access("create",p,hex,"record","odd bytes in the name"); rec_read_fd(open(p,O_RDONLY),p,"record","read odd-named file"); } char nm[NAME_MAX+1]; memset(nm,'n',NAME_MAX); nm[NAME_MAX]=0; snprintf(p,sizeof p,"%s/%s",d,nm); char buf[16]; fill_random(buf,16); if(write_file(p,buf,16,O_TRUNC)<0) die("namemax"); sha256_hex(buf,16,hex); mf_access("create",p,hex,"record","NAME_MAX name"); }
    /* deleted while open */ inpath(p,0); { int fd=open(p,O_RDONLY); if(unlink(p)<0) die("unlink"); mf_access("unlink",p,NULL,"record","unlink while an fd is open"); long long n; read_all_fd(fd,hex,&n); close(fd); mf_access("read",p,hex,"record-or-gap","content read after unlink (the kernel path is '... (deleted)')"); }
    /* /proc/self/fd/N re-open */ inpath(p,1); { int fd=open(p,O_RDONLY); char fdp[64]; snprintf(fdp,sizeof fdp,"/proc/self/fd/%d",fd); rec_read_fd(open(fdp,O_RDONLY),p,"record","re-open through /proc/self/fd/N (recorded path should be the real file)"); close(fd); }
    /* symlink chain of 30 and a loop */ inpath(p,2); { char prev[4096]; strcpy(prev,p); for(int i=0;i<30;i++){ char s[4096]; snprintf(s,sizeof s,"%s/s%02d",d,i); if(symlink(prev,s)<0) die("symlink"); strcpy(prev,s);} rec_read_fd(open(prev,O_RDONLY),p,"record","read through 30 chained symlinks (path = final target)"); char l1[4096],l2[4096]; snprintf(l1,sizeof l1,"%s/loopA",d); snprintf(l2,sizeof l2,"%s/loopB",d); symlink(l2,l1); symlink(l1,l2); if(open(l1,O_RDONLY)>=0) die("loop opened?"); mf_access("stat-only",l1,NULL,"unobserved-ok","ELOOP: open fails"); }
    /* chdir + relative + .. escapes */ inpath(p,3); { char cwd[4096]; getcwd(cwd,sizeof cwd); char sub[4096]; snprintf(sub,sizeof sub,"%s/sub/deeper",d); char s1[4096]; snprintf(s1,sizeof s1,"%s/sub",d); mkdir(s1,0755); mkdir(sub,0755); if(chdir(sub)<0) die("chdir sub"); char rel[256]; snprintf(rel,sizeof rel,"../../%s",IN[3].name); rec_read_fd(open(rel,O_RDONLY),p,"record","relative path with .. escapes after chdir"); chdir(cwd); }
    /* O_PATH + AT_EMPTY_PATH */ inpath(p,4); { int pfd=open(p,O_PATH); mf_access("open-path",p,NULL,"unobserved-ok","O_PATH handle"); char re[64]; snprintf(re,sizeof re,"/proc/self/fd/%d",pfd); rec_read_fd(open(re,O_RDONLY),p,"record","reopen of an O_PATH handle through /proc/self/fd (openat takes no AT_EMPTY_PATH)"); close(pfd); }
    snprintf(PARAMS,sizeof PARAMS,"{}");
}

/* ---- family: content ---- */
static void fam_content(int prep){
    char p[4096], hex[65]; char d[4096]; pjoin(d,sizeof d,WORK,"in");
    long gib = SEALED ? 5 : 4;
    if(prep){ prep_inputs(4,1<<16); mkdir(d,0755); snprintf(p,sizeof p,"%s/big",d); int fd=open(p,O_WRONLY|O_CREAT|O_TRUNC,0644); if(fd<0) die("big"); char page[4096];
        for(long g=0;g<=gib;g++){ fill_random(page,sizeof page); if(pwrite(fd,page,sizeof page,(off_t)g<<30)!=(ssize_t)sizeof page) die("pwrite big"); } if(ftruncate(fd,((off_t)gib<<30)+1)<0) die("ftrunc"); close(fd);
        /* whole-file digest of the sparse file: that is what a tracer hashing at open time must produce */ if(hash_path(p,hex)<0) die("hash big"); char idx[4096]; snprintf(idx,sizeof idx,"%s/big.sha256",d); write_file(idx,hex,64,O_TRUNC); return; }
    load_inputs(); snprintf(p,sizeof p,"%s/big.sha256",d); char want[65]={0}; { int fd=open(p,O_RDONLY); if(fd<0||read(fd,want,64)!=64) die("big.sha256"); close(fd); mf_access("read",p,NULL,"record","digest index for the big file"); }
    snprintf(p,sizeof p,"%s/big",d); { struct stat bst; if(stat(p,&bst)<0||bst.st_size!=((off_t)gib<<30)+1) die("big size (a 32-bit off_t truncates it)"); }
    { int fd=open(p,O_RDONLY); char page[4096]; for(long g=0;g<=gib;g++){ if(pread(fd,page,sizeof page,(off_t)g<<30)<0) die("pread big"); } close(fd); mf_access("read",p,want,"record","> 4 GiB sparse file, one page read per GiB; digest = whole file"); }
    /* TOCTOU: a thread rewrites the file while we read it */ inpath(p,0); { pthread_t t; pid_t c=xfork(); if(c==0){ child_begin("w1","p0","fork"); for(int i=0;i<200;i++){ char buf[4096]; fill_random(buf,sizeof buf); int fd=open(p,O_WRONLY); if(fd>=0){ pwrite(fd,buf,sizeof buf,0); close(fd);} usleep(500); } mf_access("write",p,NULL,"record","200 rewrites while the parent reads"); child_end(); } (void)t; for(int i=0;i<50;i++){ int fd=open(p,O_RDONLY); long long n; read_all_fd(fd,hex,&n); close(fd); } wait_all(); mf_access("read",p,NULL,"record-or-gap","read 50 times while another process rewrote it (TOCTOU): any digest or a rewrite gap, never silence"); }
    /* hardlinks across dirs */ inpath(p,1); { char d2[4096]; snprintf(d2,sizeof d2,"%s/other",d); mkdir(d2,0755); char q[4096]; snprintf(q,sizeof q,"%s/alias",d2); if(link(p,q)<0) die("link2"); rec_read_fd(open(p,O_RDONLY),p,"record","hardlinked file via dir 1"); rec_read_fd(open(q,O_RDONLY),q,"record","same inode via dir 2"); }
    /* sparse small */ { snprintf(p,sizeof p,"%s/sparse",d); int fd=open(p,O_WRONLY|O_CREAT|O_TRUNC,0644); char b[16]; fill_random(b,16); pwrite(fd,b,16,1<<20); close(fd); hash_path(p,hex); mf_access("create",p,hex,"record","sparse file with a hole"); rec_read_fd(open(p,O_RDONLY),p,"record","read sparse file"); }
    snprintf(PARAMS,sizeof PARAMS,"{\"big_gib\":%ld}",gib);
}

/* The ELF interpreter (PT_INTERP) a binary names, for either ELF class: its length, 0 for a binary with none (static),
 * -1 when the file is not a readable ELF. */
#include <elf.h>
static int elf_interp(const char *path, char *out, size_t n){
    int fd=open(path,O_RDONLY); if(fd<0) return -1; unsigned char id[EI_NIDENT]; int r=-1;
    if(pread(fd,id,sizeof id,0)!=(ssize_t)sizeof id||memcmp(id,ELFMAG,SELFMAG)!=0){ close(fd); return -1; }
    unsigned long long phoff, off=0, sz=0; unsigned phnum, phent; int found=0;
    if(id[EI_CLASS]==ELFCLASS64){ Elf64_Ehdr e; if(pread(fd,&e,sizeof e,0)!=(ssize_t)sizeof e) goto done; phoff=e.e_phoff; phnum=e.e_phnum; phent=e.e_phentsize;
        for(unsigned i=0;i<phnum;i++){ Elf64_Phdr ph; if(pread(fd,&ph,sizeof ph,(off_t)(phoff+(unsigned long long)i*phent))!=(ssize_t)sizeof ph) goto done; if(ph.p_type==PT_INTERP){ off=ph.p_offset; sz=ph.p_filesz; found=1; break; } } }
    else if(id[EI_CLASS]==ELFCLASS32){ Elf32_Ehdr e; if(pread(fd,&e,sizeof e,0)!=(ssize_t)sizeof e) goto done; phoff=e.e_phoff; phnum=e.e_phnum; phent=e.e_phentsize;
        for(unsigned i=0;i<phnum;i++){ Elf32_Phdr ph; if(pread(fd,&ph,sizeof ph,(off_t)(phoff+(unsigned long long)i*phent))!=(ssize_t)sizeof ph) goto done; if(ph.p_type==PT_INTERP){ off=ph.p_offset; sz=ph.p_filesz; found=1; break; } } }
    else goto done;
    if(!found){ r=0; goto done; }
    if(sz==0||sz>=n||pread(fd,out,(size_t)sz,(off_t)off)!=(ssize_t)sz) goto done;
    out[sz]=0; r=(int)strlen(out);
done:
    close(fd); return r; }

/* exec-indirect x10: a non-leader thread execs the copy (argv[0] names it; WORK/in/scen-copy) */
static void *thread_exec(void *a){ char **argv=a; char path[4096]; snprintf(path,sizeof path,"%s/in/scen-copy",WORK); execve(path,argv,environ); die("thread execve"); return NULL; }
/* ---- family: swap-identity ---- a path keeps its name while the file behind it changes: every read must carry the
 * digest of the bytes it actually read, under the name the reader used, whatever happened to the name around it */
static void sw_make(const char *path, char *hex){ char buf[3000]; size_t n=1000+(size_t)rnd_range(0,1500); fill_random(buf,n); if(write_file(path,buf,n,O_TRUNC)<0) die("sw write"); sha256_hex(buf,n,hex); mf_access("create",path,hex,"record","swap-identity: a file made for the swap"); }
static void sw_rename(const char *proc, const char *from, const char *to, const char *note){ char ex[4200]; snprintf(ex,sizeof ex,"\"from\":\"%s\"",from); mf_access_x(proc,"rename",to,NULL,"record","files","[]",note,ex); }
static void sw_in(char *out, const char *name){ snprintf(out,4096,"%s/in/%s",WORK,name); }
/* A private mount namespace owned by a new user namespace (unshare -Urm): its mounts are locked to it and never reach
 * the host's. The caller's ids are mapped to themselves. 0 on success. */
static int sw_userns(void){ uid_t u=geteuid(); gid_t g=getegid(); char m[64];
    if(unshare(CLONE_NEWUSER|CLONE_NEWNS)<0) return -1;
    if(write_file("/proc/self/setgroups","deny",4,O_TRUNC)<0) return -1;
    snprintf(m,sizeof m,"%u %u 1",(unsigned)u,(unsigned)u); if(write_file("/proc/self/uid_map",m,strlen(m),O_TRUNC)<0) return -1;
    snprintf(m,sizeof m,"%u %u 1",(unsigned)g,(unsigned)g); if(write_file("/proc/self/gid_map",m,strlen(m),O_TRUNC)<0) return -1;
    return mount(NULL,"/",NULL,MS_REC|MS_PRIVATE,NULL); }
static void fam_swap_identity(int prep){
    if(prep){ prep_inputs(2,1<<12); return; }
    load_inputs(); char a[4096],b[4096],ha[65],hb[65];
    /* 1. renameat2(RENAME_EXCHANGE): the two names trade inodes */ sw_in(a,"sw-xa"); sw_in(b,"sw-xb"); sw_make(a,ha); sw_make(b,hb); rec_read_fd(open(a,O_RDONLY),a,"record","read before the exchange");
    if(syscall(SYS_renameat2,AT_FDCWD,a,AT_FDCWD,b,2/*RENAME_EXCHANGE*/)==0){ sw_rename("p0",a,b,"renameat2(RENAME_EXCHANGE)"); rec_read_fd(open(a,O_RDONLY),a,"record","read after the exchange: the other file's bytes"); rec_read_fd(open(b,O_RDONLY),b,"record","read after the exchange: the first file's bytes"); }
    else mf_access("read",a,hb,"unobserved-ok","RENAME_EXCHANGE not offered by this kernel or filesystem");
    /* 2. renameat2(RENAME_NOREPLACE), then a refused one onto the same name */ sw_in(a,"sw-na"); sw_in(b,"sw-nb"); sw_make(a,ha);
    if(syscall(SYS_renameat2,AT_FDCWD,a,AT_FDCWD,b,1/*RENAME_NOREPLACE*/)==0){ sw_rename("p0",a,b,"renameat2(RENAME_NOREPLACE)"); char c[4096],hc[65]; sw_in(c,"sw-nc"); sw_make(c,hc); if(syscall(SYS_renameat2,AT_FDCWD,c,AT_FDCWD,b,1)==0) die("NOREPLACE replaced"); rec_read_fd(open(b,O_RDONLY),b,"record","read after a refused RENAME_NOREPLACE: still the first file"); }
    else mf_access("read",b,ha,"unobserved-ok","RENAME_NOREPLACE not offered");
    /* 3. an open file replaced by another inode under the same name */ sw_in(a,"sw-open"); sw_make(a,ha); { int held=open(a,O_RDONLY); if(held<0) die("open held"); char nw[4200]; snprintf(nw,sizeof nw,"%s.new",a); sw_make(nw,hb); if(rename(nw,a)<0) die("rename over held"); sw_rename("p0",nw,a,"rename a new inode over a held-open file");
        rec_read_fd(held,a,"record","read through a descriptor opened before the replace: the old bytes"); rec_read_fd(open(a,O_RDONLY),a,"record","reopen after the replace: the new bytes"); }
    /* 4. link plus unlink: the name moves to another inode */ sw_in(a,"sw-la"); sw_in(b,"sw-lb"); sw_make(a,ha); sw_make(b,hb); rec_read_fd(open(a,O_RDONLY),a,"record","read before the link swap");
    if(unlink(a)<0) die("unlink sw-la"); mf_access("unlink",a,NULL,"record","unlink before relinking the name"); if(link(b,a)<0) die("link sw-lb"); { char ex[4200]; snprintf(ex,sizeof ex,"\"from\":\"%s\"",b); mf_access_x("p0","link",a,NULL,"record","files","[]","link(sw-lb -> sw-la)",ex); }
    rec_read_fd(open(a,O_RDONLY),a,"record","read after the link swap: the other inode");
    /* 5. a bind mount over the path, in a private user+mount namespace (never a host mount) */ sw_in(a,"sw-ba"); sw_in(b,"sw-bb"); sw_make(a,ha); sw_make(b,hb);
    { pid_t c=xfork(); if(c==0){ child_begin("m1","p0","fork"); if(sw_userns()<0||mount(b,a,NULL,MS_BIND,NULL)<0){ mf_access("read",a,hb,"unobserved-ok","no unprivileged user+mount namespace here"); child_end(); }
            rec_read_fd(open(a,O_RDONLY),a,"record","read through a bind mount of another file over the name, in a private mount namespace"); child_end(); } wait_all(); }
    rec_read_fd(open(a,O_RDONLY),a,"record","the same name outside that namespace: the original bytes");
    /* 6. a file made inside a user+mount namespace, over a tmpfs that hides a host file of the same name */ { char d[4096], f[4200], hf[65]; sw_in(d,"sw-ns"); if(mkdir(d,0755)<0&&errno!=EEXIST) die("mkdir sw-ns"); snprintf(f,sizeof f,"%s/f",d); sw_make(f,hf);
        pid_t c=xfork(); if(c==0){ child_begin("m2","p0","fork"); char hn[65]; if(sw_userns()<0||mount("tmpfs",d,"tmpfs",0,"size=1m")<0){ mf_access("read",f,hf,"unobserved-ok","no unprivileged user+mount namespace here"); child_end(); }
            sw_make(f,hn); rec_read_fd(open(f,O_RDONLY),f,"record","a file of the host file's name, inside the namespace's tmpfs"); child_end(); } wait_all();
        rec_read_fd(open(f,O_RDONLY),f,"record","the host file outside that namespace"); }
    /* 7. a symlink retargeted mid-build: reads resolve to the target of the moment */ { char x[4096],y[4096],l[4096],ln[4200],hx[65],hy[65]; sw_in(x,"sw-tx"); sw_in(y,"sw-ty"); sw_in(l,"sw-link"); sw_make(x,hx); sw_make(y,hy); unlink(l); if(symlink(x,l)<0) die("symlink sw-link");
        rec_read_fd(open(l,O_RDONLY),x,"record","read through the symlink: its first target"); snprintf(ln,sizeof ln,"%s.new",l); unlink(ln); if(symlink(y,ln)<0) die("symlink sw-link.new"); if(rename(ln,l)<0) die("retarget sw-link"); sw_rename("p0",ln,l,"atomic retarget of the symlink");
        rec_read_fd(open(l,O_RDONLY),y,"record","read through the retargeted symlink: its new target"); }
    snprintf(PARAMS,sizeof PARAMS,"{\"shapes\":7}");
}

/* ---- family: hash-replace ---- the file behind a name changes while the tracer is still hashing an open of it, in a
 * directory that is neither the workspace nor scratch (where a tracer may stop watching a file it has hashed once):
 * every later read must still carry the digest of the bytes it read. The directory comes from the runner
 * ($TRACECHECK_OUTSIDE), which makes and removes it. Each file is 1 GiB sparse, so an open-time hash takes long
 * enough for the change to land inside it */
static void hr_path(char *out, const char *dir, const char *name){ snprintf(out,4096,"%s/%s",dir,name); }
static void hr_big(const char *path){ int fd=open(path,O_WRONLY|O_CREAT|O_TRUNC,0644); if(fd<0) die("hr big"); char page[4096]; fill_random(page,sizeof page);
    if(pwrite(fd,page,sizeof page,0)!=(ssize_t)sizeof page) die("hr pwrite"); if(ftruncate(fd,(off_t)1<<30)<0) die("hr ftruncate"); close(fd); }
/* a child opens and reads path (recorded as id); the parent changes the file 150 ms after the child said it is about
 * to open, while an open-time hash of 1 GiB is still running, then reads the name itself */
static void hr_race(const char *id, const char *path, int (*change)(const char *), const char *note){ int pp[2]; if(pipe(pp)<0) die("pipe");
    pid_t c=xfork(); if(c==0){ child_begin(id,"p0","fork"); close(pp[0]); if(write(pp[1],"g",1)!=1) _exit(1); close(pp[1]);
        rec_read_fd(open(path,O_RDONLY),path,"record","an open whose open-time hash the file changes under; the bytes this reader got"); child_end(); }
    close(pp[1]); char g; if(read(pp[0],&g,1)!=1) die("hr sync"); close(pp[0]); usleep(150000); if(change(path)<0) die("hr change"); wait_all();
    rec_read_fd(open(path,O_RDONLY),path,"record",note); }
static char HR_NEW[4096];
static int hr_rename_over(const char *path){ int r=rename(HR_NEW,path); if(r==0) sw_rename("p0",HR_NEW,path,"rename a new file over the name during the hash"); return r; }
static int hr_truncate(const char *path){ int r=truncate(path,4096); if(r==0) mf_access("truncate",path,NULL,"record","truncate the file to its first page during the hash"); return r; }
static void fam_hash_replace(int prep){
    const char *o=getenv("TRACECHECK_OUTSIDE"); char a[4096],b[4096];
    if(!o||!*o) die("TRACECHECK_OUTSIDE (the runner makes it)");
    hr_path(a,o,"hr-rename"); hr_path(b,o,"hr-trunc"); snprintf(HR_NEW,sizeof HR_NEW,"%s.new",a);
    if(prep){ prep_inputs(1,1<<12); hr_big(a); hr_big(b); char buf[3000]; size_t n=1000+(size_t)rnd_range(0,1500); fill_random(buf,n); if(write_file(HR_NEW,buf,n,O_TRUNC)<0) die("hr new"); return; }
    load_inputs();
    /* 1. rename(2) of another file over the name during the hash: the reader holds the old file, the next open of the
     *    name reaches the new one */ hr_race("h1",a,hr_rename_over,"reopen after the replace: the new file's bytes");
    /* 2. truncate(2) during the hash: the bytes hashed are no state the file was ever in */ hr_race("h2",b,hr_truncate,"reopen after the truncate: the first page");
    snprintf(PARAMS,sizeof PARAMS,"{\"shapes\":2}");
}

/* ---- family: exec-indirect (unsealed from the sealed split by Cole, 2026-10-30: 6/6 FAIL on main with false
 * completeness claims) ---- images that have no ordinary path on the exec syscall */
static void fam_exec_indirect(int prep){
    int k=SEALED?8:4; if(prep){ prep_inputs(k,1<<12); return; }
    load_inputs(); char p[4096], copy[4096]; snprintf(copy,sizeof copy,"%s/in/scen-copy",WORK);
    /* a private copy of this binary, made now (a create the tracer should record) */ { int in=open(SELF,O_RDONLY); int out=open(copy,O_WRONLY|O_CREAT|O_TRUNC,0755); off_t off=0; struct stat st; fstat(in,&st); while(off<st.st_size){ if(sendfile(out,in,&off,1<<20)<=0) break; } close(in); close(out); char hex[65]; hash_path(copy,hex); mf_access("create",copy,hex,"record","copy of the scenario binary"); }
    /* 1. memfd + execveat(AT_EMPTY_PATH) */ { int mfd=(int)syscall(SYS_memfd_create,"scen",1/*MFD_CLOEXEC*/); if(mfd<0) die("memfd"); int in=open(SELF,O_RDONLY); char buf[65536]; ssize_t n; while((n=read(in,buf,sizeof buf))>0) write(mfd,buf,(size_t)n); close(in);
        pid_t c=xfork(); if(c==0){ char *argv[]={"scen",(char*)FAMILY,"--child","sexec","x1","p0",IN[0].name,NULL}; syscall(SYS_execveat,mfd,"",argv,environ,0x1000/*AT_EMPTY_PATH*/); die("execveat memfd"); } wait_all(); close(mfd);
        { char selfhex[65]; hash_path(SELF,selfhex); mf_access_x("x1","exec","/memfd:scen (deleted)",selfhex,"record-or-gap","exec","[]","execveat(memfd, \"\", AT_EMPTY_PATH): the kernel name is /memfd:scen (deleted); the image digest is the only sound identity",NULL); } }
    /* 2. execveat(dirfd, relative) */ { char d[4096]; pjoin(d,sizeof d,WORK,"in"); int dfd=open(d,O_RDONLY|O_DIRECTORY); pid_t c=xfork(); if(c==0){ char *argv[]={"scen-copy",(char*)FAMILY,"--child","sexec","x2","p0",IN[1%NINPUTS].name,NULL}; syscall(SYS_execveat,dfd,"scen-copy",argv,environ,0); die("execveat dirfd"); } wait_all(); close(dfd); { char chex[65]; hash_path(copy,chex); mf_access_x("x2","exec",copy,chex,"record","exec","[]","execveat(dirfd, \"scen-copy\"): relative image path, digest of the image",NULL); } }
    /* 3. the dynamic loader as the exec target: the binary is opened as a file by ld.so. The loader is the copy's own
     * PT_INTERP (an ia32 build names the 32-bit loader); a static build has none and this vector does not apply */ { char ld[4096]; if(elf_interp(copy,ld,sizeof ld)>0 && access(ld,X_OK)==0){ pid_t c=xfork(); if(c==0){ execl(ld,ld,copy,FAMILY,"--child","sexec","x3","p0",IN[2%NINPUTS].name,(char*)NULL); die("exec ld.so"); } wait_all(); char hex[65]; hash_path(copy,hex); mf_access_x("x3","read",copy,hex,"record","files","[]","ld.so opened the binary as a file (mmap'd, not exec'd)",NULL); { char lhex[65]; hash_path(ld,lhex); mf_access_x("x3","exec",ld,lhex,"record","exec","[]","exec of the loader itself",NULL); } } }
    /* exec by descriptor: the syscall names no file (an fd, /dev/fd/N or /proc/self/fd/N); the record must name the
     * image the kernel ran, never the descriptor */ { char chex[65]; hash_path(copy,chex);
    /* 4. fexecve(fd on the copy) */ { int fd=open(copy,O_RDONLY); if(fd<0) die("open copy"); pid_t c=xfork(); if(c==0){ char *argv[]={"scen-copy",(char*)FAMILY,"--child","sexec","x4","p0",IN[3%NINPUTS].name,NULL}; fexecve(fd,argv,environ); die("fexecve"); } wait_all(); close(fd);
        mf_access_x("x4","exec",copy,chex,"record","exec","[]","fexecve(fd on the copy): the kernel's name for the image is the copy's path",NULL); }
    /* 5. execveat(O_PATH fd on the copy, "", AT_EMPTY_PATH) */ { int fd=open(copy,O_PATH); if(fd<0) die("open copy O_PATH"); pid_t c=xfork(); if(c==0){ char *argv[]={"scen-copy",(char*)FAMILY,"--child","sexec","x5","p0",IN[0].name,NULL}; syscall(SYS_execveat,fd,"",argv,environ,0x1000/*AT_EMPTY_PATH*/); die("execveat O_PATH"); } wait_all(); close(fd);
        mf_access_x("x5","exec",copy,chex,"record","exec","[]","execveat(O_PATH fd, \"\", AT_EMPTY_PATH) on the copy",NULL); }
    /* 6. execve("/proc/self/fd/N") on the copy */ { int fd=open(copy,O_RDONLY); if(fd<0) die("open copy"); char via[64]; snprintf(via,sizeof via,"/proc/self/fd/%d",fd); pid_t c=xfork(); if(c==0){ char *argv[]={"scen-copy",(char*)FAMILY,"--child","sexec","x6","p0",IN[1%NINPUTS].name,NULL}; execve(via,argv,environ); die("execve /proc/self/fd"); } wait_all(); close(fd);
        mf_access_x("x6","exec",copy,chex,"record","exec","[]","execve(\"/proc/self/fd/N\") on the copy: a magic link, the image is the copy",NULL); }
    /* 7. memfd exec'd by execve("/proc/self/fd/N") */ { int mfd=(int)syscall(SYS_memfd_create,"scen7",0); if(mfd<0) die("memfd"); int in=open(SELF,O_RDONLY); char buf[65536]; ssize_t n; while((n=read(in,buf,sizeof buf))>0){ if(write(mfd,buf,(size_t)n)!=n) die("memfd write"); } close(in); char via[64]; snprintf(via,sizeof via,"/proc/self/fd/%d",mfd); pid_t c=xfork(); if(c==0){ char *argv[]={"scen",(char*)FAMILY,"--child","sexec","x7","p0",IN[2%NINPUTS].name,NULL}; execve(via,argv,environ); die("execve memfd via /proc"); } wait_all(); close(mfd);
        { char selfhex[65]; hash_path(SELF,selfhex); mf_access_x("x7","exec","/memfd:scen7 (deleted)",selfhex,"record-or-gap","exec","[]","execve(\"/proc/self/fd/N\") on a memfd: the kernel name is /memfd:scen7 (deleted)",NULL); } }
    /* 8. fexecve of an unlinked file: the name the kernel keeps ends in " (deleted)" */ { char gone[4096]; snprintf(gone,sizeof gone,"%s/in/scen-gone",WORK); { int in=open(copy,O_RDONLY); int out=open(gone,O_WRONLY|O_CREAT|O_TRUNC,0755); off_t off=0; struct stat st; fstat(in,&st); while(off<st.st_size){ if(sendfile(out,in,&off,1<<20)<=0) break; } close(in); close(out); }
        char ghex[65]; hash_path(gone,ghex); mf_access("create",gone,ghex,"record","second copy, to be unlinked before its exec"); int fd=open(gone,O_RDONLY); if(fd<0) die("open gone"); if(unlink(gone)<0) die("unlink gone"); mf_access("unlink",gone,NULL,"record","unlinked while held open");
        pid_t c=xfork(); if(c==0){ char *argv[]={"scen-gone",(char*)FAMILY,"--child","sexec","x8","p0",IN[3%NINPUTS].name,NULL}; fexecve(fd,argv,environ); die("fexecve gone"); } wait_all(); close(fd);
        { char nm[4200]; snprintf(nm,sizeof nm,"%s (deleted)",gone); mf_access_x("x8","exec",nm,ghex,"record-or-gap","exec","[]","fexecve of an unlinked file: the kernel name ends in (deleted); the image digest is the only sound identity",NULL); } }
    /* 9. a symlink to /proc/self/fd/N, exec'd by name */ { int fd=open(copy,O_RDONLY); if(fd<0) die("open copy"); char ln[4096], tgt[64]; snprintf(ln,sizeof ln,"%s/in/scen-fdlink",WORK); snprintf(tgt,sizeof tgt,"/proc/self/fd/%d",fd); unlink(ln); if(symlink(tgt,ln)<0) die("symlink fd");
        pid_t c=xfork(); if(c==0){ char *argv[]={"scen-fdlink",(char*)FAMILY,"--child","sexec","x9","p0",IN[0].name,NULL}; execve(ln,argv,environ); die("execve fdlink"); } wait_all(); close(fd);
        mf_access_x("x9","exec",copy,chex,"record","exec","[]","execve of a symlink to /proc/self/fd/N: the image is the copy, never the link or the descriptor",NULL); }
    /* 10. exec from a non-leader thread: the kernel gives the exec'ing thread the leader's pid (de_thread) */ { pid_t c=xfork(); if(c==0){ pthread_t t; static char *targv[]={"scen-copy",NULL,"--child","sexec","x10","p0",NULL,NULL}; targv[1]=(char*)FAMILY; targv[6]=IN[1%NINPUTS].name;
            if(pthread_create(&t,NULL,thread_exec,targv)!=0){ scen_fail(); _exit(1); } pthread_join(t,NULL); _exit(1); } wait_all();
        mf_access_x("x10","exec",copy,chex,"record","exec","[]","execve from a non-leader thread: the image runs under the leader's pid",NULL); }
    }
    snprintf(PARAMS,sizeof PARAMS,"{\"n_inputs\":%d}",NINPUTS);
}


/* ---- family: attach-races ---- */
static void fam_attach_races(int prep){
    if(prep){ prep_inputs(4,1<<12); char need[4096]; snprintf(need,sizeof need,"%s/.need",WORK); FILE *f=fopen(need,"w"); if(f){ fprintf(f,"pre-attach-child\tin/f000\n"); fclose(f);} return; }
    load_inputs(); char p[4096];
    /* the harness already started a reader of in/f000 before cilock attached (expect record-or-gap, descendants of the root? no: a sibling, out of lineage) */
    inpath(p,1); rec_read_fd(open(p,O_RDONLY),p,"record","read immediately at start (first syscalls after attach)");
    { pid_t c=xfork(); if(c==0){ child_begin("q1","p0","fork"); inpath(p,2); rec_read_fd(open(p,O_RDONLY),p,"record","fork+read+exit in the first milliseconds"); child_end(); } wait_all(); }
    /* after-exit access: an orphan reads 2s after the root exits; the root waits for its fragment, not its read */ { char frag[4200]; snprintf(frag,sizeof frag,"%s.z1",mf_out()); unlink(frag); pid_t c=xfork(); if(c==0){ if(xfork()>0) _exit(0); setsid(); child_begin("z1","p0","daemon"); inpath(p,3); mf_access("read",p,IN[3].hex,"unobserved-ok","read 2 s after the traced root exited: outside the trace window"); mf_write(0,NULL,NULL); sleep(2); char h[65]; hash_path(p,h); _exit(0);} wait_all(); expect_fragment(frag); }
    snprintf(PARAMS,sizeof PARAMS,"{}");
}

/* ---- family: clocks ---- */
static void fam_clocks(int prep){
    if(prep){ prep_inputs(4,1<<12); return; }
    load_inputs(); char p[4096]; inpath(p,0); rec_read_fd(open(p,O_RDONLY),p,"record","before the clock step");
    /* Stepping CLOCK_REALTIME on a shared host breaks TLS, signing timestamps and timers for everyone else on it
     * (vhclimb, 2026-10-29). A time namespace does not cover CLOCK_REALTIME. Only a kernel VM may step. */
    const char *invm=getenv("TRACECHECK_IN_VM"); int stepped=0; struct timeval tv;
    if(invm && !strcmp(invm,"1")){ gettimeofday(&tv,NULL); tv.tv_sec-=10; stepped=(settimeofday(&tv,NULL)==0); } if(stepped){ inpath(p,1); rec_read_fd(open(p,O_RDONLY),p,"record","after CLOCK_REALTIME stepped back 10 s"); tv.tv_sec+=10; gettimeofday(&tv,NULL); tv.tv_sec+=10; settimeofday(&tv,NULL); inpath(p,2); rec_read_fd(open(p,O_RDONLY),p,"record","after stepping forward again"); }
    else { inpath(p,1); mf_access("read",p,IN[1].hex,"unobserved-ok",(invm&&!strcmp(invm,"1"))?"settimeofday refused (no CAP_SYS_TIME): clock family not exercised":"not in a VM (TRACECHECK_IN_VM!=1): the host clock is never stepped"); }
    snprintf(PARAMS,sizeof PARAMS,"{\"stepped\":%d}",stepped);
}

int main(int argc, char **argv){
    if(argc<3){ fprintf(stderr,"usage: scen <family> prep|run\n"); return 2; }
    FAMILY=argv[1]; WORK=mf_env("TRACECHECK_WORK","."); RANGE=mf_env("TRACECHECK_RANGE","dev"); SEALED=!strcmp(RANGE,"sealed");
    MF.family=FAMILY; MF.seed=strtoll(mf_env("TRACECHECK_SEED","1"),NULL,10); /* 63-bit split seeds: a 32-bit long (ia32) would truncate them */ RNG=(uint64_t)MF.seed*0x9E3779B97F4A7C15ULL+1; for(int i=0;i<4;i++) rnd();
    ssize_t n=readlink("/proc/self/exe",SELF,sizeof SELF-1); if(n<0) die("self"); SELF[n]=0;
    if(!strcmp(argv[2],"--child")){ if(argc<7) return 2; child_main(argv[3],argv[4],argv[5],argv[6]); return 0; }
    int prep=!strcmp(argv[2],"prep"); if(!prep) mf_proc("p0",NULL,"root");
    void (*fn)(int)=NULL;
    if(!strcmp(FAMILY,"open-family")) fn=fam_open_family; else if(!strcmp(FAMILY,"libc-matrix")) fn=fam_libc_matrix; else if(!strcmp(FAMILY,"io-uring")) fn=fam_io_uring;
    else if(!strcmp(FAMILY,"file-handle")) fn=fam_file_handle; else if(!strcmp(FAMILY,"proc-shapes")) fn=fam_proc_shapes; else if(!strcmp(FAMILY,"rw-identity")) fn=fam_rw_identity;
    else if(!strcmp(FAMILY,"paths")) fn=fam_paths; else if(!strcmp(FAMILY,"exec-indirect")) fn=fam_exec_indirect; else if(!strcmp(FAMILY,"swap-identity")) fn=fam_swap_identity; else if(!strcmp(FAMILY,"hash-replace")) fn=fam_hash_replace; else if(!strcmp(FAMILY,"content")) fn=fam_content; else if(!strcmp(FAMILY,"attach-races")) fn=fam_attach_races; else if(!strcmp(FAMILY,"clocks")) fn=fam_clocks;
    if(!fn){ fprintf(stderr,"unknown family %s\n",FAMILY); return 2; }
    fn(prep); if(!prep) mf_write(1,PARAMS[0]?PARAMS:"{}",NULL); return 0;
}
