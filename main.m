#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <CommonCrypto/CommonCryptor.h>
#import <CommonCrypto/CommonDigest.h>
#import <sys/stat.h>
#import <sys/mman.h>
#import <fcntl.h>
#import <unistd.h>
#import <dirent.h>
#import <stdio.h>
#import <string.h>
#import <stdlib.h>
#import <stdarg.h>
#import <limits.h>
#import <pthread.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>

#define VER "4.0"
#define MAXPAY 8
#define MAXFD  256
#define MAXIMG 1400
#define MAXSLOT 900
#define MAXSWZ 48
#define MAXTRY 3
#define LOGMAX 524288

typedef struct __SecStaticCode *SecStaticCodeRef;
typedef struct __SecCode *SecCodeRef;
typedef struct __SecRequirement *SecRequirementRef;
typedef struct __SecTask *SecTaskRef;
typedef uint32_t SecCSFlags;
#define CS_OPS_STATUS 0
#define CS_VALID_ 0x0000001
#define CS_DEBUGGED_ 0x10000000

typedef struct mach_header_64 mach_header_t;
typedef struct segment_command_64 segment_command_t;
typedef struct section_64 section_t;
typedef struct nlist_64 nlist_t;

static const char *KEY = "Yg&tc%DEuh6%Zc^8";
static const char *IV  = "6oyZDr22E3ychjM%";
static const char *H_CONST = "00770007d45fe15664db57df30274f5c49daaa04f276be030f20686e673c833b";

static NSString *home(void){ return NSHomeDirectory(); }
static NSString *cacheDir(void){ return [home() stringByAppendingPathComponent:@"Documents/contentcache/Compulsory/ios/gameassetbundles"]; }
static NSString *payloadDir(void){ return [home() stringByAppendingPathComponent:@"Documents/FFPayload"]; }
static NSString *origDir(void){ return [home() stringByAppendingPathComponent:@"Documents/FFOriginal"]; }
static NSString *logPath(void){ return [home() stringByAppendingPathComponent:@"Documents/ffdylib.log"]; }
static NSString *flagPath(void){ return [home() stringByAppendingPathComponent:@"Documents/FFPayload/.verbose"]; }

/* ================= state ================= */
static volatile int gReady = 0;
static volatile int gVerbose = 0;
static __thread int inLog = 0;
static pthread_mutex_t gLock = PTHREAD_MUTEX_INITIALIZER;
static long gSeq = 0;
static void *gOwnBase = NULL;
static uint32_t gOwnIndex = 0xFFFFFFFF;
static char gOwnName[256];
static void *gMainBase = NULL;
static char gMainPath[PATH_MAX];
static unsigned char gProc[MAXIMG];
static unsigned char gTry[MAXIMG];
static int gMainHidden = 0;
static uint32_t gLastCount = 0;

static char *gDisk[MAXPAY];
static char *gPay[MAXPAY];
static NSData *gData[MAXPAY];
static int gWr[MAXPAY];
static int gPayN = 0;

static void *libsys(void){ static void *h=NULL; if(!h) h=dlopen("/usr/lib/libSystem.B.dylib",RTLD_NOW); return h; }
static void *REAL(const char *s){ void *h=libsys(); return h?dlsym(h,s):NULL; }
static void *ANY(const char *s){ return dlsym(RTLD_DEFAULT,s); }

/* ================= log ================= */
static void LOGv(NSString *fmt, va_list a) {
    if (inLog) return;
    inLog = 1;
    @autoreleasepool {
        @try {
            NSString *s = [[NSString alloc] initWithFormat:fmt arguments:a];
            NSString *line = [NSString stringWithFormat:@"[%06ld] %@\n", ++gSeq, s];
            NSString *p = logPath();
            NSFileManager *fm = [NSFileManager defaultManager];
            NSDictionary *at = [fm attributesOfItemAtPath:p error:NULL];
            if (at && [at fileSize] > LOGMAX) [fm removeItemAtPath:p error:NULL];
            if (![fm fileExistsAtPath:p]) [fm createFileAtPath:p contents:nil attributes:nil];
            NSFileHandle *h = [NSFileHandle fileHandleForWritingAtPath:p];
            [h seekToEndOfFile];
            [h writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
            [h closeFile];
        } @catch (NSException *e) {}
    }
    inLog = 0;
}
static void LOG(NSString *f, ...)  { va_list a; va_start(a,f); LOGv(f,a); va_end(a); }
static void LOGF(NSString *f, ...) { if(!gVerbose) return; va_list a; va_start(a,f); LOGv(f,a); va_end(a); }
static const char *caller(void){
    Dl_info d;
    if (dladdr(__builtin_return_address(0),&d) && d.dli_fname){
        const char *s = strrchr(d.dli_fname,'/');
        return s ? s+1 : d.dli_fname;
    }
    return "?";
}

/* ================= originals ================= */
static int   (*r_open)(const char*,int,...);
static int   (*r_open_nc)(const char*,int,...);
static int   (*r_open_dp)(const char*,int,...);
static int   (*r_openat)(int,const char*,int,...);
static FILE *(*r_fopen)(const char*,const char*);
static int   (*r_close)(int);
static int   (*r_unlink)(const char*);
static int   (*r_unlinkat)(int,const char*,int);
static int   (*r_rename)(const char*,const char*);
static int   (*r_renameat)(int,const char*,int,const char*);
static int   (*r_remove)(const char*);
static int   (*r_stat)(const char*,struct stat*);
static int   (*r_lstat)(const char*,struct stat*);
static int   (*r_fstatat)(int,const char*,struct stat*,int);
static int   (*r_fstat)(int,struct stat*);
static int   (*r_access)(const char*,int);
static int   (*r_faccessat)(int,const char*,int,int);
static int   (*r_getattrlist)(const char*,void*,void*,size_t,unsigned long);
static int   (*r_fgetattrlist)(int,const char*,void*,void*,size_t,unsigned long);
static struct dirent *(*r_readdir)(DIR*);
static struct dirent *(*r_readdir_i64)(DIR*);
static uint32_t (*r_imgcount)(void);
static const char *(*r_imgname)(uint32_t);
static const mach_header_t *(*r_imghdr)(uint32_t);
static intptr_t (*r_imgslide)(uint32_t);
static const mach_header_t *(*r_imgcontaining)(const void*);
static int (*r_dladdr)(const void*,Dl_info*);
static int (*r_csops)(pid_t,unsigned int,void*,size_t);
static int (*r_csopsat)(pid_t,unsigned int,void*,size_t,void*);
static OSStatus (*p_scv)(SecStaticCodeRef,SecCSFlags,SecRequirementRef);
static OSStatus (*p_scve)(SecStaticCodeRef,SecCSFlags,SecRequirementRef,CFErrorRef*);
static OSStatus (*p_codevalid)(SecCodeRef,SecCSFlags,SecRequirementRef);
static OSStatus (*p_scinfo)(SecCodeRef,SecCSFlags,CFDictionaryRef*);
static CFTypeRef (*p_ent)(SecTaskRef,CFStringRef,CFErrorRef*);
static CFStringRef (*p_signid)(SecTaskRef,CFErrorRef*);

/* ================= hide ================= */
static const char *kHidePaths[] = {
    "/var/jb","/usr/lib/substitute","/usr/lib/libsubstitute","/usr/lib/libhooker",
    "/usr/lib/substrate","/usr/lib/frida","/usr/sbin/frida-server","/usr/bin/cycript",
    "/var/lib/dpkg","/var/cache/apt","/etc/apt","/private/preboot",
    "/Applications/Cydia.app","/Applications/Sileo.app","/Applications/TrollStore.app",
    "/.installed_trollstore","/var/mobile/Media/Filza",NULL
};
static const char *kHideNames[] = { "FFPayload","FFOriginal","ffdylib.log",NULL };

static inline BOOL hidePath(const char *p){
    if(!p||p[0]!='/')return NO;
    for(int i=0;kHidePaths[i];i++){
        size_t l=strlen(kHidePaths[i]);
        if(!strncmp(p,kHidePaths[i],l)&&(p[l]==0||p[l]=='/'))return YES;
    }
    return NO;
}
static inline BOOL hideName(const char *n){
    if(!n)return NO;
    for(int i=0;kHideNames[i];i++) if(!strcmp(n,kHideNames[i]))return YES;
    return NO;
}

/* ================= payload ================= */
static inline const char *base(const char *p){ const char *b=p?strrchr(p,'/'):NULL; return b?b+1:p; }

static int payIdx(const char *p){
    if(!p||!gPayN)return -1;
    const char *b=base(p);
    if(!b||!*b)return -1;
    for(int i=0;i<gPayN;i++)
        if(!strcmp(b,gDisk[i])||!strcmp(b,gPay[i])) return i;
    return -1;
}
static inline NSData *payloadFor(const char *p){
    int i=payIdx(p);
    return i<0?nil:gData[i];
}
static inline const char *payPath(const char *p){
    static __thread char b[PATH_MAX];
    snprintf(b,sizeof(b),"%s/%s",payloadDir().fileSystemRepresentation,base(p));
    return b;
}
static inline const char *diskPath(const char *p){
    static __thread char b[PATH_MAX];
    int i=payIdx(p);
    if(i>=0) snprintf(b,sizeof(b),"%s/%s",cacheDir().fileSystemRepresentation,gDisk[i]);
    else     snprintf(b,sizeof(b),"%s",p);
    return b;
}

static void wrBegin(const char *p){
    int i=payIdx(p); if(i<0)return;
    pthread_mutex_lock(&gLock); gWr[i]++; pthread_mutex_unlock(&gLock);
}
static void wrEnd(const char *p){
    int i=payIdx(p); if(i<0)return;
    pthread_mutex_lock(&gLock); if(gWr[i]>0)gWr[i]--; pthread_mutex_unlock(&gLock);
}

static NSData *readAll(const char *p){
    struct stat s;
    if(!r_stat||r_stat(p,&s)!=0||s.st_size<=0||s.st_size>8*1024*1024)return nil;
    int fd=r_open(p,O_RDONLY,0); if(fd<0)return nil;
    NSMutableData *d=[NSMutableData dataWithLength:(NSUInteger)s.st_size];
    size_t got=0;
    while(got<d.length){
        ssize_t n=read(fd,(uint8_t*)d.mutableBytes+got,d.length-got);
        if(n<=0)break;
        got+=(size_t)n;
    }
    r_close(fd);
    d.length=got;
    return d;
}
static BOOL sameBytes(const char *a,const char *b){
    NSData *x=readAll(a), *y=readAll(b);
    if(!x||!y||x.length!=y.length)return NO;
    return !memcmp(x.bytes,y.bytes,x.length);
}

static void addPay(const char *file,const char *disk){
    if(gPayN>=MAXPAY)return;
    NSString *pp=[payloadDir() stringByAppendingPathComponent:@(file)];
    NSData *d=[NSData dataWithContentsOfFile:pp];
    if(!d.length||d.length>50*1024*1024)return;
    gPay[gPayN]=strdup(file);
    gDisk[gPayN]=strdup(disk?disk:file);
    gData[gPayN]=d;
    gPayN++;
}
static void loadPayloads(void){
    NSFileManager *fm=[NSFileManager defaultManager];
    [fm createDirectoryAtPath:payloadDir() withIntermediateDirectories:YES attributes:nil error:NULL];
    [fm createDirectoryAtPath:origDir()    withIntermediateDirectories:YES attributes:nil error:NULL];
    gVerbose=[fm fileExistsAtPath:flagPath()];

    NSMutableArray *cand=[NSMutableArray array];
    for(NSString *n in [fm contentsOfDirectoryAtPath:payloadDir() error:NULL])
        if(![n hasPrefix:@"."]) [cand addObject:n];
    if(!cand.count)
        for(NSString *n in [fm contentsOfDirectoryAtPath:home() error:NULL])
            if([n hasPrefix:@"cache_res"]&&![n hasSuffix:@".bak"]) [cand addObject:n];

    NSArray *disk=[fm contentsOfDirectoryAtPath:cacheDir() error:NULL];
    NSMutableArray *orph=[NSMutableArray array];
    for(NSString *n in disk) if([n hasPrefix:@"cache_res"]) [orph addObject:n];

    for(NSString *n in cand){
        NSString *m=nil;
        if([disk containsObject:n]) m=n;
        else if(orph.count==1) m=orph[0];
        addPay(n.UTF8String,m.UTF8String);
    }
    LOG(@"payloads=%d verbose=%d disk=%lu",gPayN,gVerbose,(unsigned long)orph.count);
    for(int i=0;i<gPayN;i++){
        NSString *o=[origDir() stringByAppendingPathComponent:@(gDisk[i])];
        struct stat st;
        BOOL has=r_stat&&r_stat(o.fileSystemRepresentation,&st)==0;
        LOG(@"  %s -> %s | len=%lu orig=%lld%s",gPay[i],gDisk[i],
            (unsigned long)gData[i].length,has?(long long)st.st_size:-1,
            (!has||(unsigned long long)st.st_size==gData[i].length)?"":" <== DIFF");
    }
}

/* ================= stamp / restore ================= */
static void stamp(const char *dst,const char *src){
    struct stat s;
    if(r_stat&&r_stat(src,&s)==0){
        struct timespec t[2]={s.st_atimespec,s.st_mtimespec};
        utimensat(AT_FDCWD,dst,t,0);
    }
}
static void restorePath(const char *p){
    NSData *d=payloadFor(p);
    if(!d.length||!r_open)return;
    const char *real=diskPath(p);
    const char *src=payPath(p);

    NSData *cur=readAll(real);
    if(cur&&cur.length==d.length&&!memcmp(cur.bytes,d.bytes,d.length)){
        stamp(real,src);
        LOGF(@"touch %s",base(real));
        return;
    }
    int fd=r_open(real,O_WRONLY|O_CREAT|O_TRUNC,0644);
    if(fd<0)return;
    const uint8_t *b=d.bytes; size_t l=d.length;
    while(l){ ssize_t w=write(fd,b,l); if(w<=0)break; b+=w; l-=w; }
    r_close(fd);
    chmod(real,0644);
    stamp(real,src);
    LOG(@"RESTORE %s",base(real));
}
static void restoreAsync(const char *p){
    char *c=strdup(p);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,60000000LL),dispatch_get_global_queue(0,0),^{
        @autoreleasepool{ restorePath(c); free(c); }
    });
}

static char gFd[MAXFD];
static char gFdPath[MAXFD][PATH_MAX];
static void trackFd(int fd,const char *p){
    if(fd<0||fd>=MAXFD)return;
    pthread_mutex_lock(&gLock); gFd[fd]=1; strlcpy(gFdPath[fd],p,PATH_MAX); pthread_mutex_unlock(&gLock);
}
static BOOL untrackFd(int fd,char *o){
    if(fd<0||fd>=MAXFD)return NO;
    BOOL h=NO;
    pthread_mutex_lock(&gLock);
    if(gFd[fd]){ gFd[fd]=0; strlcpy(o,gFdPath[fd],PATH_MAX); h=YES; }
    pthread_mutex_unlock(&gLock);
    return h;
}
static void captureOriginal(const char *p){
    const char *n=base(p); if(!n)return;
    NSString *dst=[origDir() stringByAppendingPathComponent:@(n)];
    if([[NSFileManager defaultManager] fileExistsAtPath:dst])return;
    struct stat st;
    if(!r_stat||r_stat(p,&st)!=0||st.st_size<=0)return;
    if(payloadFor(p)&&sameBytes(p,payPath(p))){ LOGF(@"skip capture (payload)"); return; }
    NSData *d=readAll(p);
    if(!d.length)return;
    if([d writeToFile:dst atomically:YES]){
        stamp(dst.fileSystemRepresentation,p);
        LOG(@"CAPTURE %s",n);
    }
}

/* ================= fs hooks ================= */
static int h_open(const char *p,int f,...){
    mode_t m=0;
    if(f&O_CREAT){va_list a;va_start(a,f);m=(mode_t)va_arg(a,int);va_end(a);}
    if(!gReady||!payloadFor(p)){
        if(gReady&&hidePath(p)){struct stat s;if(r_stat&&r_stat(p,&s)!=0){errno=ENOENT;return -1;}}
        return r_open(p,f,m);
    }
    if(f&(O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND)){
        if(f&O_EXCL)f&=~O_EXCL;
        LOGF(@"W open [%s]",caller());
        int fd=r_open(diskPath(p),f,m);
        if(fd>=0){trackFd(fd,p);wrBegin(p);}
        return fd;
    }
    int fd=r_open(payPath(p),f,m);
    return fd>=0?fd:r_open(p,f,m);
}
static int h_open_nc(const char *p,int f,...){
    mode_t m=0;
    if(f&O_CREAT){va_list a;va_start(a,f);m=(mode_t)va_arg(a,int);va_end(a);}
    if(!gReady||!payloadFor(p)||!r_open_nc)return r_open_nc(p,f,m);
    if(f&(O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND)){
        if(f&O_EXCL)f&=~O_EXCL;
        int fd=r_open_nc(diskPath(p),f,m);
        if(fd>=0){trackFd(fd,p);wrBegin(p);}
        return fd;
    }
    int fd=r_open_nc(payPath(p),f,m);
    return fd>=0?fd:r_open_nc(p,f,m);
}
static int h_open_dp(const char *p,int f,...){
    mode_t m=0;
    if(f&O_CREAT){va_list a;va_start(a,f);m=(mode_t)va_arg(a,int);va_end(a);}
    if(!r_open_dp)return h_open(p,f,m);
    if(!gReady||!payloadFor(p))return r_open_dp(p,f,m);
    if(f&(O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND)){
        if(f&O_EXCL)f&=~O_EXCL;
        int fd=r_open_dp(diskPath(p),f,m);
        if(fd>=0){trackFd(fd,p);wrBegin(p);}
        return fd;
    }
    int fd=r_open_dp(payPath(p),f,m);
    return fd>=0?fd:r_open_dp(p,f,m);
}
static int h_openat(int d,const char *p,int f,...){
    mode_t m=0;
    if(f&O_CREAT){va_list a;va_start(a,f);m=(mode_t)va_arg(a,int);va_end(a);}
    if(!gReady||!payloadFor(p)){
        if(gReady&&hidePath(p)){struct stat s;if(r_fstatat&&r_fstatat(d,p,&s,0)!=0){errno=ENOENT;return -1;}}
        return r_openat(d,p,f,m);
    }
    if(f&(O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND)){
        if(f&O_EXCL)f&=~O_EXCL;
        int fd=r_openat(d,diskPath(p),f,m);
        if(fd>=0){trackFd(fd,p);wrBegin(p);}
        return fd;
    }
    int fd=r_openat(d,payPath(p),f,m);
    return fd>=0?fd:r_openat(d,p,f,m);
}
static FILE *h_fopen(const char *p,const char *m){
    if(!gReady||!payloadFor(p)){
        if(gReady&&hidePath(p)){struct stat s;if(r_stat&&r_stat(p,&s)!=0){errno=ENOENT;return NULL;}}
        return r_fopen(p,m);
    }
    if(strpbrk(m,"wa+")){
        FILE *f=r_fopen(diskPath(p),m);
        if(f)wrBegin(p);
        return f;
    }
    FILE *f=r_fopen(payPath(p),m);
    return f?f:r_fopen(p,m);
}
static int h_close(int fd){
    char p[PATH_MAX];
    if(untrackFd(fd,p)){
        captureOriginal(diskPath(p));
        wrEnd(p);
        int r=r_close(fd);
        restoreAsync(p);
        return r;
    }
    return r_close(fd);
}
static int h_unlink(const char *p){int r=r_unlink(p);if(gReady&&payloadFor(p))restoreAsync(p);return r;}
static int h_unlinkat(int d,const char *p,int f){int r=r_unlinkat(d,p,f);if(gReady&&payloadFor(p))restoreAsync(p);return r;}
static int h_rename(const char *a,const char *b){int r=r_rename(a,b);if(gReady&&payloadFor(b))restoreAsync(b);return r;}
static int h_renameat(int da,const char *a,int db,const char *b){int r=r_renameat(da,a,db,b);if(gReady&&payloadFor(b))restoreAsync(b);return r;}
static int h_remove(const char *p){int r=r_remove(p);if(gReady&&payloadFor(p))restoreAsync(p);return r;}
static int h_stat(const char *p,struct stat *s){
    if(gReady&&payloadFor(p)){int r=r_stat(payPath(p),s);return r==0?r:r_stat(diskPath(p),s);}
    if(gReady&&hidePath(p)&&r_stat(p,s)!=0){errno=ENOENT;return -1;}
    return r_stat(p,s);
}
static int h_lstat(const char *p,struct stat *s){
    if(gReady&&payloadFor(p)){int r=r_lstat(payPath(p),s);return r==0?r:r_lstat(diskPath(p),s);}
    if(gReady&&hidePath(p)&&r_lstat(p,s)!=0){errno=ENOENT;return -1;}
    return r_lstat(p,s);
}
static int h_fstatat(int d,const char *p,struct stat *s,int f){
    if(gReady&&payloadFor(p)){int r=r_fstatat(d,payPath(p),s,f);return r==0?r:r_fstatat(d,diskPath(p),s,f);}
    if(gReady&&hidePath(p)&&r_fstatat(d,p,s,f)!=0){errno=ENOENT;return -1;}
    return r_fstatat(d,p,s,f);
}
static int h_fstat(int fd,struct stat *s){return r_fstat(fd,s);}
static int h_access(const char *p,int m){
    if(gReady&&payloadFor(p)){int r=r_access(payPath(p),m);return r==0?r:r_access(diskPath(p),m);}
    if(gReady&&hidePath(p)){struct stat s;if(r_stat&&r_stat(p,&s)!=0){errno=ENOENT;return -1;}}
    return r_access(p,m);
}
static int h_faccessat(int d,const char *p,int m,int f){
    if(gReady&&payloadFor(p)){int r=r_faccessat(d,payPath(p),m,f);return r==0?r:r_faccessat(d,diskPath(p),m,f);}
    if(gReady&&hidePath(p)&&r_fstatat&&r_fstatat(d,p,NULL,0)!=0){errno=ENOENT;return -1;}
    return r_faccessat(d,p,m,f);
}
static int h_getattrlist(const char *p,void *a,void *b,size_t s,unsigned long o){
    if(gReady&&payloadFor(p)){int r=r_getattrlist(payPath(p),a,b,s,o);return r==0?r:r_getattrlist(diskPath(p),a,b,s,o);}
    if(gReady&&hidePath(p)){struct stat st;if(r_stat&&r_stat(p,&st)!=0){errno=ENOENT;return -1;}}
    return r_getattrlist(p,a,b,s,o);
}
static int h_fgetattrlist(int fd,const char *p,void *a,void *b,size_t s,unsigned long o){return r_fgetattrlist(fd,p,a,b,s,o);}
static struct dirent *h_readdir(DIR *d){struct dirent *e=r_readdir(d);while(e&&hideName(e->d_name))e=r_readdir(d);return e;}
static struct dirent *h_readdir_i64(DIR *d){if(!r_readdir_i64)return h_readdir(d);struct dirent *e=r_readdir_i64(d);while(e&&hideName(e->d_name))e=r_readdir_i64(d);return e;}

/* ================= dyld ================= */
static inline BOOL ownOK(void){return gOwnIndex!=0xFFFFFFFF;}
static inline uint32_t realIdx(uint32_t i){return ownOK()?(i<gOwnIndex?i:i+1):i;}
static uint32_t h_imgcount(void){uint32_t c=r_imgcount();return (ownOK()&&c)?c-1:c;}
static const char *h_imgname(uint32_t i){if(i>=h_imgcount())return NULL;return realIdx(i)==gOwnIndex?gMainPath:r_imgname(realIdx(i));}
static const mach_header_t *h_imghdr(uint32_t i){if(i>=h_imgcount())return NULL;return realIdx(i)==gOwnIndex?(const mach_header_t*)gMainBase:r_imghdr(realIdx(i));}
static intptr_t h_imgslide(uint32_t i){if(i>=h_imgcount())return 0;return realIdx(i)==gOwnIndex?_dyld_get_image_vmaddr_slide(gOwnIndex):r_imgslide(realIdx(i));}
static const mach_header_t *h_imgcontaining(const void *a){const mach_header_t *h=r_imgcontaining(a);return (void*)h==gOwnBase?(const mach_header_t*)gMainBase:h;}
static int h_dladdr(const void *a,Dl_info *i){int r=r_dladdr(a,i);if(r&&i&&(void*)i->dli_fbase==gOwnBase){i->dli_fbase=gMainBase;i->dli_fname=gMainPath;i->dli_sname=NULL;i->dli_saddr=NULL;}return r;}

/* ================= codesign ================= */
static int h_csops(pid_t p,unsigned int o,void *a,size_t s){int r=r_csops(p,o,a,s);if(r==0&&o==CS_OPS_STATUS&&a&&s>=4){uint32_t*f=a;*f=(*f|CS_VALID_)&~CS_DEBUGGED_;}return r;}
static int h_csopsat(pid_t p,unsigned int o,void *a,size_t s,void *t){int r=r_csopsat(p,o,a,s,t);if(r==0&&o==CS_OPS_STATUS&&a&&s>=4){uint32_t*f=a;*f=(*f|CS_VALID_)&~CS_DEBUGGED_;}return r;}
static OSStatus h_scv(SecStaticCodeRef c,SecCSFlags f,SecRequirementRef q){if(p_scv)p_scv(c,f,q);return 0;}
static OSStatus h_scve(SecStaticCodeRef c,SecCSFlags f,SecRequirementRef q,CFErrorRef*e){if(p_scve)p_scve(c,f,q,e);if(e)*e=NULL;return 0;}
static OSStatus h_codevalid(SecCodeRef c,SecCSFlags f,SecRequirementRef q){if(p_codevalid)p_codevalid(c,f,q);return 0;}
static OSStatus h_scinfo(SecCodeRef c,SecCSFlags f,CFDictionaryRef*i){
    if(p_scinfo&&p_scinfo(c,f,i)==0&&i&&*i)return 0;
    NSString *bid=[[NSBundle mainBundle] bundleIdentifier]?:@"app";
    if(i)*i=(__bridge_retained CFDictionaryRef)@{@"identifier":bid,@"flags":@(0)};
    return 0;
}
static CFTypeRef h_ent(SecTaskRef t,CFStringRef e,CFErrorRef*r){CFTypeRef v=p_ent?p_ent(t,e,r):NULL;if(v)return v;if(e&&CFEqual(e,CFSTR("get-task-allow")))return kCFBooleanTrue;return NULL;}
static CFStringRef h_signid(SecTaskRef t,CFErrorRef*e){CFStringRef v=p_signid?p_signid(t,e):NULL;return v?v:(__bridge CFStringRef)([[NSBundle mainBundle] bundleIdentifier]?:@"app");}

/* ================= fishhook ================= */
struct rb { const char *n; void *rep; void **old; };
struct rbe { size_t n; struct rb *r; struct rbe *next; };
static struct rbe *gHead=NULL;
static void **gSlot[MAXSLOT]; static void *gWant[MAXSLOT]; static int gSlotN=0;
static struct { Class c; SEL s; IMP imp; BOOL cls; } gSwz[MAXSWZ]; static int gSwzN=0;

static void prepend(struct rb r[],size_t n){
    struct rbe *e=malloc(sizeof(*e)); if(!e)return;
    e->r=malloc(sizeof(struct rb)*n); if(!e->r){free(e);return;}
    memcpy(e->r,r,sizeof(struct rb)*n); e->n=n; e->next=gHead; gHead=e;
}
static BOOL writable(void *a,size_t l){
    if(!a||!l)return NO;
    size_t pg=(size_t)getpagesize();
    uintptr_t s=(uintptr_t)a&~(pg-1), e=((uintptr_t)a+l+pg-1)&~(pg-1);
    return vm_protect(mach_task_self(),(vm_address_t)s,e-s,false,VM_PROT_READ|VM_PROT_WRITE|VM_PROT_COPY)==KERN_SUCCESS;
}
static int rbSec(section_t *sec,intptr_t sl,nlist_t *sym,char *str,uint32_t *ind,uint32_t nind){
    if(!sec||!sym||!str||!ind||!sec->size||sec->size%sizeof(void*))return 0;
    uint32_t idx=sec->reserved1,cnt=(uint32_t)(sec->size/sizeof(void*));
    if(idx+cnt>nind)return 0;
    void **slots=(void**)(sec->addr+sl);
    if(!writable(slots,sec->size))return 0;
    int hits=0;
    for(uint32_t i=0;i<cnt;i++){
        uint32_t si=ind[idx+i];
        if(si==INDIRECT_SYMBOL_ABS||si==INDIRECT_SYMBOL_LOCAL||si==(INDIRECT_SYMBOL_LOCAL|INDIRECT_SYMBOL_ABS))continue;
        char *nm=str+sym[si].n_un.n_strx;
        for(struct rbe *e=gHead;e;e=e->next){
            for(size_t j=0;j<e->n;j++){
                if(strcmp(nm,e->r[j].n))continue;
                if(slots[i]!=e->r[j].rep){
                    if(e->r[j].old)*e->r[j].old=slots[i];
                    slots[i]=e->r[j].rep;
                    if(gSlotN<MAXSLOT){gSlot[gSlotN]=&slots[i];gWant[gSlotN]=e->r[j].rep;gSlotN++;}
                    hits++;
                }
                goto nx;
            }
        }
    nx:;
    }
    return hits;
}
static int rbImg(const mach_header_t *h,intptr_t sl){
    if(!h||h->magic!=MH_MAGIC_64||h->ncmds>20000)return 0;
    segment_command_t *le=NULL; struct symtab_command *st=NULL; struct dysymtab_command *dy=NULL;
    uintptr_t cur=(uintptr_t)h+sizeof(mach_header_t);
    for(uint32_t i=0;i<h->ncmds;i++){
        segment_command_t *sc=(segment_command_t*)cur;
        if(sc->cmdsize<sizeof(struct load_command))break;
        if(sc->cmd==LC_SEGMENT_64&&!strcmp(sc->segname,SEG_LINKEDIT))le=sc;
        else if(sc->cmd==LC_SYMTAB)st=(struct symtab_command*)sc;
        else if(sc->cmd==LC_DYSYMTAB)dy=(struct dysymtab_command*)sc;
        cur+=sc->cmdsize;
    }
    if(!le||!st||!dy||!dy->nindirectsyms)return 0;
    uintptr_t lb=sl+le->vmaddr-le->fileoff;
    nlist_t *sym=(nlist_t*)(lb+st->symoff);
    char *str=(char*)(lb+st->stroff);
    uint32_t *ind=(uint32_t*)(lb+dy->indirectsymoff);
    int hits=0;
    cur=(uintptr_t)h+sizeof(mach_header_t);
    for(uint32_t i=0;i<h->ncmds;i++){
        segment_command_t *sc=(segment_command_t*)cur;
        if(sc->cmdsize<sizeof(struct load_command))break;
        if(sc->cmd==LC_SEGMENT_64&&(!strcmp(sc->segname,SEG_DATA)||!strcmp(sc->segname,"__DATA_CONST")||!strcmp(sc->segname,"__AUTH_CONST"))){
            if(sc->cmdsize<(sizeof(segment_command_t)+sc->nsects*sizeof(section_t))){cur+=sc->cmdsize;continue;}
            section_t *s=(section_t*)(cur+sizeof(segment_command_t));
            for(uint32_t j=0;j<sc->nsects;j++){
                uint32_t t=s[j].flags&SECTION_TYPE;
                if(t==S_LAZY_SYMBOL_POINTERS||t==S_NON_LAZY_SYMBOL_POINTERS)
                    hits+=rbSec(&s[j],sl,sym,str,ind,dy->nindirectsyms);
            }
        }
        cur+=sc->cmdsize;
    }
    return hits;
}
static int hideLC(const mach_header_t *h){
    if(!h||!gOwnName[0]||h->ncmds>20000)return 0;
    int n=0;
    uintptr_t cur=(uintptr_t)h+sizeof(mach_header_t);
    for(uint32_t i=0;i<h->ncmds;i++){
        struct load_command *lc=(struct load_command*)cur;
        if(lc->cmdsize<sizeof(struct load_command))break;
        if((lc->cmd==LC_LOAD_DYLIB||lc->cmd==LC_LOAD_WEAK_DYLIB)&&lc->cmdsize>=sizeof(struct uuid_command)){
            struct dylib_command *dc=(struct dylib_command*)lc;
            const char *nm=(const char*)lc+dc->dylib.name.offset;
            if(strstr(nm,gOwnName)&&writable(lc,lc->cmdsize)){
                uint32_t sz=lc->cmdsize;
                lc->cmd=LC_UUID; lc->cmdsize=sizeof(struct uuid_command);
                memset((uint8_t*)lc+8,0,sz-8);
                n++;
            }
        }
        cur+=lc->cmdsize;
    }
    return n;
}
static BOOL isTarget(const char *nm){
    if(!nm)return NO;
    if(strstr(nm,"FreeFire.app"))return YES;
    if(strstr(nm,"UnityFramework"))return YES;
    return NO;
}
static void sweep(void){
    uint32_t c=r_imgcount?r_imgcount():0;
    if(c>MAXIMG)c=MAXIMG;
    int done=0;
    for(uint32_t i=0;i<c;i++){
        if(gProc[i])continue;
        const mach_header_t *h=(const mach_header_t*)r_imghdr(i);
        if(!h||(void*)h==gOwnBase){gProc[i]=1;continue;}
        const char *nm=r_imgname(i);
        if(!isTarget(nm)){gProc[i]=1;continue;}
        int hits=rbImg(h,r_imgslide(i));
        if(hits){gProc[i]=1;done++;LOGF(@"bind %s +%d",nm,hits);}
        else if(++gTry[i]>=MAXTRY){gProc[i]=1;LOGF(@"give up %s",nm);}
    }
    if(done)LOG(@"sweep=%d",done);
    if(!gMainHidden){ gMainHidden=1; if(gMainBase&&hideLC((const mach_header_t*)gMainBase))LOG(@"main LC hidden"); }
}
static void installTable(void){
    struct rb r[64]; size_t rn=0;
#define ADD(x,y,z) do{r[rn].n=x;r[rn].rep=(void*)y;r[rn].old=(void**)&z;rn++;}while(0)
    ADD("_open",h_open,r_open); ADD("_open$NOCANCEL",h_open_nc,r_open_nc); ADD("_openat",h_openat,r_openat);
    ADD("_fopen",h_fopen,r_fopen); ADD("_close",h_close,r_close);
    ADD("_unlink",h_unlink,r_unlink); ADD("_unlinkat",h_unlinkat,r_unlinkat);
    ADD("_rename",h_rename,r_rename); ADD("_renameat",h_renameat,r_renameat); ADD("_remove",h_remove,r_remove);
    ADD("_stat",h_stat,r_stat); ADD("_lstat",h_lstat,r_lstat); ADD("_fstatat",h_fstatat,r_fstatat); ADD("_fstat",h_fstat,r_fstat);
    ADD("_access",h_access,r_access); ADD("_faccessat",h_faccessat,r_faccessat);
    ADD("_getattrlist",h_getattrlist,r_getattrlist); ADD("_fgetattrlist",h_fgetattrlist,r_fgetattrlist);
    ADD("_readdir",h_readdir,r_readdir); ADD("_readdir$INODE64",h_readdir_i64,r_readdir_i64);
    ADD("_dyld_image_count",h_imgcount,r_imgcount); ADD("_dyld_get_image_name",h_imgname,r_imgname);
    ADD("_dyld_get_image_header",h_imghdr,r_imghdr); ADD("_dyld_get_image_vmaddr_slide",h_imgslide,r_imgslide);
    ADD("_dyld_get_image_header_containing_address",h_imgcontaining,r_imgcontaining);
    ADD("dladdr",h_dladdr,r_dladdr);
    r_open_dp=REAL("open_dprotected_np");
    if(r_open_dp)ADD("_open_dprotected_np",h_open_dp,r_open_dp);
    if(r_csops)ADD("csops",h_csops,r_csops);
    if(r_csopsat)ADD("csops_audittoken",h_csopsat,r_csopsat);
    if(p_scv)ADD("SecStaticCodeCheckValidity",h_scv,p_scv);
    if(p_scve)ADD("SecStaticCodeCheckValidityWithErrors",h_scve,p_scve);
    if(p_codevalid)ADD("SecCodeCheckValidity",h_codevalid,p_codevalid);
    if(p_scinfo)ADD("SecCodeCopySigningInformation",h_scinfo,p_scinfo);
    if(p_ent)ADD("SecTaskCopyValueForEntitlement",h_ent,p_ent);
    if(p_signid)ADD("SecTaskCopySigningIdentifier",h_signid,p_signid);
#undef ADD
    prepend(r,rn);
}
static int repair(void){
    int f=0;
    for(int i=0;i<gSlotN;i++){
        if(!gSlot[i]||!gWant[i]||*gSlot[i]==gWant[i])continue;
        if(writable(gSlot[i],sizeof(void*))){*gSlot[i]=gWant[i];f++;}
    }
    for(int i=0;i<gSwzN;i++){
        Method m=gSwz[i].cls?class_getClassMethod(gSwz[i].c,gSwz[i].s):class_getInstanceMethod(gSwz[i].c,gSwz[i].s);
        if(m&&method_getImplementation(m)!=gSwz[i].imp){method_setImplementation(m,gSwz[i].imp);f++;}
    }
    return f;
}

/* ================= objc ================= */
static id (*oDF)(id,SEL,NSString*); static id (*oIF)(id,SEL,NSString*);
static id (*oDFO)(id,SEL,NSString*,NSUInteger,NSError**);
static id (*oHR)(id,SEL,NSString*); static id (*oAT)(id,SEL,NSString*,NSError**);
static id (*oLS)(id,SEL,NSString*,NSError**); static BOOL (*oEX)(id,SEL,NSString*);

static id nDF(id s,SEL c,NSString *p){if(gReady&&payloadFor(p.fileSystemRepresentation))return oDF(s,c,@(payPath(p.fileSystemRepresentation)));return oDF(s,c,p);}
static id nIF(id s,SEL c,NSString *p){if(gReady&&payloadFor(p.fileSystemRepresentation))return oIF(s,c,@(payPath(p.fileSystemRepresentation)));return oIF(s,c,p);}
static id nDFO(id s,SEL c,NSString *p,NSUInteger o,NSError **e){if(gReady&&payloadFor(p.fileSystemRepresentation))return oDFO(s,c,@(payPath(p.fileSystemRepresentation)),o,e);return oDFO(s,c,p,o,e);}
static id nHR(id s,SEL c,NSString *p){if(gReady&&payloadFor(p.fileSystemRepresentation))return oHR(s,c,@(payPath(p.fileSystemRepresentation)));return oHR(s,c,p);}
static id nAT(id s,SEL c,NSString *p,NSError **e){if(gReady&&payloadFor(p.fileSystemRepresentation))return oAT(s,c,@(payPath(p.fileSystemRepresentation)),e);return oAT(s,c,p,e);}
static id nLS(id s,SEL c,NSString *p,NSError **e){
    NSArray *a=oLS(s,c,p,e); if(!a)return a;
    NSMutableArray *m=[NSMutableArray arrayWithCapacity:a.count];
    for(NSString *x in a) if(!hideName(x.UTF8String))[m addObject:x];
    return m;
}
static BOOL nEX(id s,SEL c,NSString *p){
    if(gReady&&hidePath(p.fileSystemRepresentation)){struct stat st;return r_stat&&r_stat(p.fileSystemRepresentation,&st)==0;}
    return oEX(s,c,p);
}
static void swz(Class c,SEL s,IMP n,void **o){
    Method m=class_getInstanceMethod(c,s); if(!m)return;
    *o=(void*)method_getImplementation(m); method_setImplementation(m,n);
    if(gSwzN<MAXSWZ){gSwz[gSwzN].c=c;gSwz[gSwzN].s=s;gSwz[gSwzN].imp=n;gSwz[gSwzN].cls=NO;gSwzN++;}
}
static void swzc(Class c,SEL s,IMP n,void **o){
    Method m=class_getClassMethod(c,s); if(!m)return;
    *o=(void*)method_getImplementation(m); method_setImplementation(m,n);
    if(gSwzN<MAXSWZ){gSwz[gSwzN].c=c;gSwz[gSwzN].s=s;gSwz[gSwzN].imp=n;gSwz[gSwzN].cls=YES;gSwzN++;}
}

/* ================= crypto ================= */
static NSData *aes(NSData *in,CCOperation op){
    if(!in.length)return in;
    size_t n=0; NSMutableData *o=[NSMutableData dataWithLength:in.length+kCCBlockSizeAES128];
    if(CCCrypt(op,kCCAlgorithmAES,kCCOptionPKCS7Padding,KEY,strlen(KEY),IV,in.bytes,in.length,o.mutableBytes,o.length,&n)!=kCCSuccess)return nil;
    o.length=n; return o;
}
static NSData *b64d(NSString *s){return [[NSData alloc] initWithBase64EncodedString:s options:NSDataBase64DecodingIgnoreUnknownCharacters];}
static NSString *b64e(NSData *d){return [d base64EncodedStringWithOptions:0];}

static NSData *cleanProto(NSData *in){
    const uint8_t *b=in.bytes; NSUInteger n=in.length,i=0;
    NSMutableData *out=[NSMutableData data];
    while(i<n){
        NSUInteger t0=i; uint64_t tag=0; int sh=0; uint8_t c;
        do{ if(i>=n)return in; c=b[i++]; tag|=(uint64_t)(c&0x7F)<<sh; sh+=7; }while(c&0x80);
        uint64_t f=tag>>3; int w=tag&7;
        if(w==2){
            NSUInteger l0=i; uint64_t len=0; sh=0;
            do{ if(i>=n)return in; c=b[i++]; len|=(uint64_t)(c&0x7F)<<sh; sh+=7; }while(c&0x80);
            if(i+len>n)return in;
            [out appendBytes:b+t0 length:(i-t0)];
            if(f==3||f==4||f==7){out.length-=(i-l0);uint8_t z=0;[out appendBytes:&z length:1];i+=len;}
            else{[out appendBytes:b+i length:len];i+=len;}
        } else if(w==0){while(i<n&&(b[i]&0x80))i++;if(i>=n)return in;i++;[out appendBytes:b+t0 length:(i-t0)];}
        else if(w==5){if(i+4>n)return in;[out appendBytes:b+t0 length:(i+4-t0)];i+=4;}
        else if(w==1){if(i+8>n)return in;[out appendBytes:b+t0 length:(i+8-t0)];i+=8;}
        else return in;
    }
    return out;
}
static NSData *cleanReport(NSData *body){
    @try{
        NSString *s=[[NSString alloc] initWithData:body encoding:NSUTF8StringEncoding];
        id o=[NSJSONSerialization JSONObjectWithData:body options:0 error:NULL];
        BOOL enc=NO;
        if(!o&&s){NSData *p=aes(b64d(s),kCCDecrypt);if(p){o=[NSJSONSerialization JSONObjectWithData:p options:0 error:NULL];enc=YES;}}
        if(![o isKindOfClass:[NSDictionary class]])return body;
        NSMutableDictionary *m=[o mutableCopy];
        m[@"nRoot"]=@0;m[@"nSimu"]=@0;m[@"nAccel"]=@0;m[@"nDebug"]=@0;
        m[@"nModify"]=@0;m[@"nRepack"]=@0;m[@"nResign"]=@0;m[@"jb"]=@0;m[@"thSigMatch"]=@1;
        m[@"h"]=@(H_CONST);
        NSData *j=[NSJSONSerialization dataWithJSONObject:m options:0 error:NULL];
        if(!j)return body;
        if(!enc)return j;
        NSData *ct=aes(j,kCCEncrypt); if(!ct)return body;
        return [[b64e(ct) dataUsingEncoding:NSUTF8StringEncoding] mutableCopy]?:body;
    }@catch(NSException *e){return body;}
}
static void (*oBody)(id,SEL,NSData*);
static void nBody(id s,SEL c,NSData *b){
    @try{
        if(gReady&&b.length>40){
            NSString *u=[(NSURLRequest*)s URL].absoluteString;
            if(u){
                if([u containsString:@"dataReportIosPv"])b=cleanReport(b);
                else if([u containsString:@"CheckHackBehavior"]){
                    NSString *t=[[NSString alloc] initWithData:b encoding:NSUTF8StringEncoding];
                    NSData *p=t?aes(b64d(t),kCCDecrypt):nil;
                    if(p){NSData *e=aes(cleanProto(p),kCCEncrypt);if(e)b=[[b64e(e) dataUsingEncoding:NSUTF8StringEncoding] mutableCopy];}
                }
            }
        }
    }@catch(NSException *e){}
    oBody(s,c,b);
}

/* ================= verify ================= */
static NSString *sha1Of(const char *p){
    NSData *d=readAll(p);
    if(!d)return @"-";
    unsigned char h[CC_SHA1_DIGEST_LENGTH];
    CC_SHA1(d.bytes,(CC_LONG)d.length,h);
    NSMutableString *s=[NSMutableString string];
    for(int i=0;i<CC_SHA1_DIGEST_LENGTH;i++)[s appendFormat:@"%02x",h[i]];
    return s;
}
static void selfCheck(void){
    @autoreleasepool{
        if(!gPayN){LOG(@"!! FFPayload فاضي");return;}
        for(int i=0;i<gPayN;i++){
            NSString *pp=[payloadDir() stringByAppendingPathComponent:@(gPay[i])];
            NSString *tp=[cacheDir() stringByAppendingPathComponent:@(gDisk[i])];
            if(![[NSFileManager defaultManager] fileExistsAtPath:pp]){LOG(@"!! payload missing %s",gPay[i]);continue;}
            if(![[NSFileManager defaultManager] fileExistsAtPath:tp]){LOG(@"!! target missing -> restore");restorePath(tp.fileSystemRepresentation);continue;}
            if(sameBytes(pp.fileSystemRepresentation,tp.fileSystemRepresentation))LOG(@"OK %s ACTIVE",gDisk[i]);
            else{LOG(@"!! differs -> restore");restorePath(tp.fileSystemRepresentation);}
        }
    }
}
static void enforce(void){
    @autoreleasepool{
        if(!gPayN||!r_stat)return;
        for(int i=0;i<gPayN;i++){
            if(gWr[i]>0)continue;
            char p[PATH_MAX];
            snprintf(p,sizeof(p),"%s/%s",cacheDir().fileSystemRepresentation,gDisk[i]);
            NSString *pp=[payloadDir() stringByAppendingPathComponent:@(gPay[i])];
            struct stat a,b;
            if(r_stat(pp.fileSystemRepresentation,&b)!=0)continue;
            if(r_stat(p,&a)==0&&a.st_size==b.st_size&&a.st_mtime==b.st_mtime)continue;
            restorePath(p);
        }
    }
}
static int gTick=0;
static void tick(void){
    @autoreleasepool{
        gTick++;
        uint32_t c=r_imgcount?r_imgcount():0;
        if(c!=gLastCount){gLastCount=c;sweep();}
        enforce();
        if(gTick%15==0){int f=repair();if(f)LOG(@"repair=%d",f);}
        if(gTick%150==0)selfCheck();
    }
    int64_t d=gTick<150?150000000LL:1500000000LL;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,d),dispatch_get_global_queue(0,0),^{tick();});
}

/* ================= boot ================= */
__attribute__((constructor)) static void boot(void){
    @autoreleasepool{
        gMainBase=(void*)_dyld_get_image_header(0);
        const char *mn=_dyld_get_image_name(0);
        if(mn)strlcpy(gMainPath,mn,PATH_MAX);
        Dl_info me; dladdr((void*)&boot,&me);
        gOwnBase=me.dli_fbase;
        uint32_t c0=_dyld_image_count();
        for(uint32_t i=0;i<c0;i++) if((void*)_dyld_get_image_header(i)==gOwnBase){gOwnIndex=i;break;}
        if(me.dli_fname){const char *b=strrchr(me.dli_fname,'/');strlcpy(gOwnName,b?b+1:me.dli_fname,sizeof(gOwnName));}

        r_open=REAL("open");r_open_nc=REAL("open$NOCANCEL");r_openat=REAL("openat");
        r_fopen=REAL("fopen");r_close=REAL("close");
        r_unlink=REAL("unlink");r_unlinkat=REAL("unlinkat");r_rename=REAL("rename");
        r_renameat=REAL("renameat");r_remove=REAL("remove");
        r_stat=REAL("stat");r_lstat=REAL("lstat");r_fstatat=REAL("fstatat");r_fstat=REAL("fstat");
        r_access=REAL("access");r_faccessat=REAL("faccessat");
        r_getattrlist=REAL("getattrlist");r_fgetattrlist=REAL("fgetattrlist");
        r_readdir=REAL("readdir");r_readdir_i64=REAL("readdir$INODE64");
        r_imgcount=REAL("_dyld_image_count");r_imgname=REAL("_dyld_get_image_name");
        r_imghdr=REAL("_dyld_get_image_header");r_imgslide=REAL("_dyld_get_image_vmaddr_slide");
        r_imgcontaining=REAL("_dyld_get_image_header_containing_address");r_dladdr=REAL("dladdr");
        r_csops=ANY("csops");r_csopsat=ANY("csops_audittoken");
        p_scv=ANY("SecStaticCodeCheckValidity");p_scve=ANY("SecStaticCodeCheckValidityWithErrors");
        p_codevalid=ANY("SecCodeCheckValidity");p_scinfo=ANY("SecCodeCopySigningInformation");
        p_ent=ANY("SecTaskCopyValueForEntitlement");p_signid=ANY("SecTaskCopySigningIdentifier");

        LOG(@"=== FF %s ===",VER);
        loadPayloads();
        for(int i=0;i<gPayN;i++){
            NSString *o=[origDir() stringByAppendingPathComponent:@(gDisk[i])];
            NSString *t=[cacheDir() stringByAppendingPathComponent:@(gDisk[i])];
            LOG(@"  sha1 orig=%s target=%s payload=%s",
                sha1Of(o.fileSystemRepresentation).UTF8String,
                sha1Of(t.fileSystemRepresentation).UTF8String,
                sha1Of(payPath(gDisk[i])).UTF8String);
        }
        installTable();
        sweep();
        gLastCount=r_imgcount?r_imgcount():0;

        swzc([NSData class],@selector(dataWithContentsOfFile:),(IMP)nDF,(void**)&oDF);
        swz([NSData class],@selector(initWithContentsOfFile:),(IMP)nIF,(void**)&oIF);
        swzc([NSData class],@selector(dataWithContentsOfFile:options:error:),(IMP)nDFO,(void**)&oDFO);
        swzc([NSFileHandle class],@selector(fileHandleForReadingAtPath:),(IMP)nHR,(void**)&oHR);
        swz([NSFileManager class],@selector(attributesOfItemAtPath:error:),(IMP)nAT,(void**)&oAT);
        swz([NSFileManager class],@selector(contentsOfDirectoryAtPath:error:),(IMP)nLS,(void**)&oLS);
        swz([NSFileManager class],@selector(fileExistsAtPath:),(IMP)nEX,(void**)&oEX);

        Method m=class_getInstanceMethod(objc_getClass("NSMutableURLRequest"),@selector(setHTTPBody:));
        if(m){oBody=(void*)method_getImplementation(m);method_setImplementation(m,(IMP)nBody);}

        gReady=1;
        LOG(@"ready slots=%d",gSlotN);
        selfCheck();
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,250000000LL),dispatch_get_global_queue(0,0),^{tick();});
    }
}
