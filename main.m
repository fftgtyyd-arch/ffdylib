#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <CommonCrypto/CommonCryptor.h>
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

typedef struct __SecStaticCode *SecStaticCodeRef;
typedef struct __SecCode *SecCodeRef;
typedef struct __SecRequirement *SecRequirementRef;
typedef struct __SecTask *SecTaskRef;
typedef uint32_t SecCSFlags;

#define CS_OPS_STATUS 0
#define CS_VALID_ 0x0000001
#define CS_DEBUGGED_ 0x10000000

#if defined(__LP64__)
typedef struct mach_header_64 mach_header_t;
typedef struct segment_command_64 segment_command_t;
typedef struct section_64 section_t;
typedef struct nlist_64 nlist_t;
#else
typedef struct mach_header mach_header_t;
typedef struct segment_command segment_command_t;
typedef struct section section_t;
typedef struct nlist nlist_t;
#endif

static const char *KEY = "Yg&tc%DEuh6%Zc^8";
static const char *IV  = "6oyZDr22E3ychjM%";

static NSString *home(void){ return NSHomeDirectory(); }
static NSString *cacheDir(void){ return [home() stringByAppendingPathComponent:@"Documents/contentcache/Compulsory/ios/gameassetbundles"]; }
static NSString *payloadDir(void){ return [home() stringByAppendingPathComponent:@"Documents/FFPayload"]; }
static NSString *origDir(void){ return [home() stringByAppendingPathComponent:@"Documents/FFOriginal"]; }
static NSString *logPath(void){ return [home() stringByAppendingPathComponent:@"Documents/ffdylib.log"]; }

static void LOG(NSString *fmt, ...) {
    @try {
        va_list a; va_start(a, fmt);
        NSString *s = [[NSString alloc] initWithFormat:fmt arguments:a];
        va_end(a);
        NSString *line = [NSString stringWithFormat:@"[%@] %@\n", [NSDate date], s];
        NSString *p = logPath();
        if (![[NSFileManager defaultManager] fileExistsAtPath:p])
            [[NSFileManager defaultManager] createFileAtPath:p contents:nil attributes:nil];
        NSFileHandle *h = [NSFileHandle fileHandleForWritingAtPath:p];
        [h seekToEndOfFile];
        [h writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
        [h closeFile];
    } @catch (NSException *e) {}
}
static const char *caller(void) {
    Dl_info d;
    if (dladdr(__builtin_return_address(0), &d) && d.dli_fname) {
        const char *s = strrchr(d.dli_fname, '/');
        return s ? s + 1 : d.dli_fname;
    }
    return "?";
}

/* ============ state ============ */
static NSDictionary<NSString*, NSData*> *gPayloads = nil;
#define MAXPAY 8
static char *gPayName[MAXPAY];
static NSData *gPayData[MAXPAY];
static int gPayN = 0;
static pthread_mutex_t gLock = PTHREAD_MUTEX_INITIALIZER;
static void *gOwnBase = NULL;
static uint32_t gOwnIndex = 0xFFFFFFFF;
static char gOwnName[256];
static void *gMainBase = NULL;
static char gMainPath[PATH_MAX];
static NSMutableSet *gSeenURLs = nil;

/* ============ originals ============ */
static int   (*r_open)(const char *, int, ...);
static int   (*r_open_nc)(const char *, int, ...);
static int   (*r_open_dp)(const char *, int, ...);
static int   (*r_openat)(int, const char *, int, ...);
static FILE *(*r_fopen)(const char *, const char *);
static int   (*r_close)(int);
static int   (*r_unlink)(const char *);
static int   (*r_unlinkat)(int, const char *, int);
static int   (*r_rename)(const char *, const char *);
static int   (*r_renameat)(int, const char *, int, const char *);
static int   (*r_remove)(const char *);
static int   (*r_stat)(const char *, struct stat *);
static int   (*r_lstat)(const char *, struct stat *);
static int   (*r_fstatat)(int, const char *, struct stat *, int);
static int   (*r_fstat)(int, struct stat *);
static int   (*r_access)(const char *, int);
static int   (*r_faccessat)(int, const char *, int, int);
static int   (*r_getattrlist)(const char *, void *, void *, size_t, unsigned long);
static int   (*r_fgetattrlist)(int, const char *, void *, void *, size_t, unsigned long);
static struct dirent *(*r_readdir)(DIR *);
static struct dirent *(*r_readdir_i64)(DIR *);
static uint32_t (*r_imgcount)(void);
static const char *(*r_imgname)(uint32_t);
static const mach_header_t *(*r_imghdr)(uint32_t);
static intptr_t (*r_imgslide)(uint32_t);
static const mach_header_t *(*r_imgcontaining)(const void *);
static int (*r_dladdr)(const void *, Dl_info *);
static int (*r_csops)(pid_t, unsigned int, void *, size_t);
static int (*r_csopsat)(pid_t, unsigned int, void *, size_t, void *);

static OSStatus (*p_scv)(SecStaticCodeRef, SecCSFlags, SecRequirementRef);
static OSStatus (*p_scve)(SecStaticCodeRef, SecCSFlags, SecRequirementRef, CFErrorRef *);
static OSStatus (*p_codevalid)(SecCodeRef, SecCSFlags, SecRequirementRef);
static OSStatus (*p_scinfo)(SecCodeRef, SecCSFlags, CFDictionaryRef *);
static CFTypeRef (*p_ent)(SecTaskRef, CFStringRef, CFErrorRef *);
static CFStringRef (*p_signid)(SecTaskRef, CFErrorRef *);
static CFStringRef *kIdent = NULL;
static CFStringRef *kFlags = NULL;

static void *libsys(void) { static void *h = NULL; if (!h) h = dlopen("/usr/lib/libSystem.B.dylib", RTLD_NOW); return h; }
static void *REAL(const char *s) { void *h = libsys(); return h ? dlsym(h, s) : NULL; }
static void *ANY(const char *s) { return dlsym(RTLD_DEFAULT, s); }

/* ============ hide lists ============ */
static const char *kHidePaths[] = {
    "/var/jb", "/usr/lib/substitute", "/usr/lib/libsubstitute", "/usr/lib/libhooker",
    "/usr/lib/substrate", "/usr/lib/frida", "/usr/sbin/frida-server", "/usr/bin/cycript",
    "/var/lib/dpkg", "/var/cache/apt", "/etc/apt", "/private/preboot",
    "/Applications/Cydia.app", "/Applications/Sileo.app", "/Applications/TrollStore.app",
    "/.installed_trollstore", "/var/mobile/Media/Filza",
    "/var/mobile/Library/Preferences/com.saurik.Cydia.plist", NULL
};
static const char *kHideNames[] = { "FFPayload", "FFOriginal", "ffdylib.log", NULL };

static inline BOOL hidePath(const char *p) {
    if (!p || p[0] != '/') return NO;
    for (int i = 0; kHidePaths[i]; i++)
        if (strncmp(p, kHidePaths[i], strlen(kHidePaths[i])) == 0) return YES;
    return NO;
}
static inline BOOL hideName(const char *n) {
    if (!n) return NO;
    for (int i = 0; kHideNames[i]; i++) if (strcmp(n, kHideNames[i]) == 0) return YES;
    return NO;
}

/* ============ payload ============ */
static void loadPayloads(void) {
    NSMutableDictionary *m = [NSMutableDictionary dictionary];
    NSArray *names = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:payloadDir() error:NULL];
    for (NSString *n in names) {
        if ([n hasPrefix:@"."] || gPayN >= MAXPAY) continue;
        NSData *d = [NSData dataWithContentsOfFile:[payloadDir() stringByAppendingPathComponent:n]];
        if (!d.length) continue;
        m[n] = d;
        gPayName[gPayN] = strdup(n.UTF8String);
        gPayData[gPayN] = d;
        gPayN++;
    }
    gPayloads = [m copy];
    LOG(@"payloads=%d", gPayN);
    for (int i = 0; i < gPayN; i++) {
        NSString *o = [origDir() stringByAppendingPathComponent:@(gPayName[i])];
        struct stat st;
        if (r_stat && r_stat(o.fileSystemRepresentation, &st) == 0)
            LOG(@"  original %s size=%lld payload=%lu%s", gPayName[i], (long long)st.st_size,
                (unsigned long)gPayData[i].length,
                ((unsigned long long)st.st_size == gPayData[i].length) ? "" : "  <== SIZE_MISMATCH");
        else LOG(@"  original %s = MISSING", gPayName[i]);
    }
}
static inline NSData *payloadFor(const char *path) {
    if (!path || !gPayN || !strstr(path, "contentcache")) return nil;
    const char *b = strrchr(path, '/');
    if (!b) return nil;
    b++;
    for (int i = 0; i < gPayN; i++) if (strcmp(b, gPayName[i]) == 0) return gPayData[i];
    return nil;
}
static inline const char *payloadPathFor(const char *path) {
    static char buf[PATH_MAX];
    const char *b = strrchr(path, '/');
    snprintf(buf, sizeof(buf), "%s/%s", payloadDir().fileSystemRepresentation, b ? b + 1 : path);
    return buf;
}

#define MAXFD 192
static int gFd[MAXFD];
static char gFdPath[MAXFD][PATH_MAX];
static void trackFd(int fd, const char *p) {
    if (fd < 0 || fd >= MAXFD) return;
    pthread_mutex_lock(&gLock); gFd[fd] = 1; strlcpy(gFdPath[fd], p, PATH_MAX); pthread_mutex_unlock(&gLock);
}
static BOOL untrackFd(int fd, char *out) {
    if (fd < 0 || fd >= MAXFD) return NO;
    BOOL hit = NO;
    pthread_mutex_lock(&gLock);
    if (gFd[fd]) { gFd[fd] = 0; strlcpy(out, gFdPath[fd], PATH_MAX); hit = YES; }
    pthread_mutex_unlock(&gLock);
    return hit;
}
static void restorePath(const char *path) {
    NSData *d = payloadFor(path);
    if (!d.length || !r_open) return;
    int fd = r_open(path, O_WRONLY|O_CREAT|O_TRUNC, 0644);
    if (fd < 0) return;
    const uint8_t *b = d.bytes; size_t left = d.length;
    while (left > 0) { ssize_t w = write(fd, b, left); if (w <= 0) break; b += w; left -= w; }
    r_close(fd);
    chmod(path, 0644);
}
static void restoreAsync(const char *path) {
    NSString *p = @(path);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 50000000LL), dispatch_get_global_queue(0,0), ^{
        restorePath(p.fileSystemRepresentation);
    });
}
static void captureOriginal(const char *path) {
    const char *b = strrchr(path, '/'); if (!b) return;
    NSString *dst = [origDir() stringByAppendingPathComponent:@(b + 1)];
    if ([[NSFileManager defaultManager] fileExistsAtPath:dst]) return;
    struct stat st;
    if (!r_stat || r_stat(path, &st) != 0 || st.st_size <= 0) return;
    int in = r_open(path, O_RDONLY, 0); if (in < 0) return;
    int out = r_open(dst.fileSystemRepresentation, O_WRONLY|O_CREAT|O_TRUNC, 0644);
    if (out >= 0) {
        char buf[65536]; ssize_t n;
        while ((n = read(in, buf, sizeof(buf))) > 0) write(out, buf, n);
        r_close(out);
        LOG(@"CAPTURED original %s size=%lld payload=%lu", path, (long long)st.st_size,
            (unsigned long)payloadFor(path).length);
    }
    r_close(in);
}

/* ============ file handlers ============ */
static int h_open(const char *p, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) { va_list a; va_start(a, flags); mode = (mode_t)va_arg(a, int); va_end(a); }
    NSData *pl = payloadFor(p);
    if (!pl) {
        if (hidePath(p)) { struct stat st; if (r_stat && r_stat(p, &st) != 0) { errno = ENOENT; return -1; } }
        return r_open(p, flags, mode);
    }
    if (flags & (O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND)) {
        if (flags & O_EXCL) flags &= ~O_EXCL;
        struct stat st; long long cur = (r_stat(p, &st) == 0) ? (long long)st.st_size : -1;
        LOG(@"C open W [%s] %s (disk=%lld payload=%lu)", caller(), p, cur, (unsigned long)pl.length);
        int fd = r_open(p, flags, mode);
        if (fd >= 0) trackFd(fd, p);
        return fd;
    }
    LOG(@"C open R [%s] %s", caller(), p);
    return r_open(payloadPathFor(p), flags, mode);
}
static int h_open_nc(const char *p, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) { va_list a; va_start(a, flags); mode = (mode_t)va_arg(a, int); va_end(a); }
    NSData *pl = payloadFor(p);
    if (!pl || !r_open_nc) return r_open_nc(p, flags, mode);
    if (flags & (O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND)) {
        if (flags & O_EXCL) flags &= ~O_EXCL;
        int fd = r_open_nc(p, flags, mode);
        if (fd >= 0) trackFd(fd, p);
        return fd;
    }
    return r_open_nc(payloadPathFor(p), flags, mode);
}
static int h_open_dp(const char *p, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) { va_list a; va_start(a, flags); mode = (mode_t)va_arg(a, int); va_end(a); }
    if (!r_open_dp) return h_open(p, flags, mode);
    NSData *pl = payloadFor(p);
    if (!pl) return r_open_dp(p, flags, mode);
    if (flags & (O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND)) {
        if (flags & O_EXCL) flags &= ~O_EXCL;
        int fd = r_open_dp(p, flags, mode);
        if (fd >= 0) trackFd(fd, p);
        return fd;
    }
    return r_open_dp(payloadPathFor(p), flags, mode);
}
static int h_openat(int d, const char *p, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) { va_list a; va_start(a, flags); mode = (mode_t)va_arg(a, int); va_end(a); }
    NSData *pl = payloadFor(p);
    if (!pl) {
        if (hidePath(p)) { struct stat st; if (r_fstatat && r_fstatat(d, p, &st, 0) != 0) { errno = ENOENT; return -1; } }
        return r_openat(d, p, flags, mode);
    }
    if (flags & (O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND)) {
        if (flags & O_EXCL) flags &= ~O_EXCL;
        LOG(@"C openat W [%s] %s", caller(), p);
        int fd = r_openat(d, p, flags, mode);
        if (fd >= 0) trackFd(fd, p);
        return fd;
    }
    return r_openat(d, payloadPathFor(p), flags, mode);
}
static FILE *h_fopen(const char *p, const char *m) {
    NSData *pl = payloadFor(p);
    if (!pl) {
        if (hidePath(p)) { struct stat st; if (r_stat && r_stat(p, &st) != 0) { errno = ENOENT; return NULL; } }
        return r_fopen(p, m);
    }
    if (strpbrk(m, "wa+")) { LOG(@"C fopen W [%s] %s", caller(), p); return r_fopen(p, m); }
    LOG(@"C fopen R [%s] %s", caller(), p);
    return r_fopen(payloadPathFor(p), m);
}
static int h_close(int fd) {
    char path[PATH_MAX];
    if (untrackFd(fd, path)) { captureOriginal(path); int r = r_close(fd); restoreAsync(path); return r; }
    return r_close(fd);
}
static int h_unlink(const char *p) { int r = r_unlink(p); if (payloadFor(p)) { LOG(@"C unlink [%s] %s", caller(), p); restoreAsync(p); } return r; }
static int h_unlinkat(int d, const char *p, int f) { int r = r_unlinkat(d, p, f); if (payloadFor(p)) restoreAsync(p); return r; }
static int h_rename(const char *a, const char *b) { int r = r_rename(a, b); if (payloadFor(b)) { LOG(@"C rename [%s] -> %s", caller(), b); restoreAsync(b); } return r; }
static int h_renameat(int da, const char *a, int db, const char *b) { int r = r_renameat(da, a, db, b); if (payloadFor(b)) restoreAsync(b); return r; }
static int h_remove(const char *p) { int r = r_remove(p); if (payloadFor(p)) restoreAsync(p); return r; }
static int h_stat(const char *p, struct stat *st) {
    if (payloadFor(p)) { LOG(@"C stat [%s] %s", caller(), p); return r_stat(payloadPathFor(p), st); }
    if (hidePath(p) && r_stat(p, st) != 0) { errno = ENOENT; return -1; }
    return r_stat(p, st);
}
static int h_lstat(const char *p, struct stat *st) {
    if (payloadFor(p)) return r_lstat(payloadPathFor(p), st);
    if (hidePath(p) && r_lstat(p, st) != 0) { errno = ENOENT; return -1; }
    return r_lstat(p, st);
}
static int h_fstatat(int d, const char *p, struct stat *st, int f) {
    if (payloadFor(p)) { LOG(@"C fstatat [%s] %s", caller(), p); return r_fstatat(d, payloadPathFor(p), st, f); }
    if (hidePath(p) && r_fstatat(d, p, st, f) != 0) { errno = ENOENT; return -1; }
    return r_fstatat(d, p, st, f);
}
static int h_fstat(int fd, struct stat *st) { return r_fstat(fd, st); }
static int h_access(const char *p, int m) {
    if (payloadFor(p)) return r_access(payloadPathFor(p), m);
    if (hidePath(p)) { struct stat st; if (r_stat && r_stat(p, &st) != 0) { errno = ENOENT; return -1; } }
    return r_access(p, m);
}
static int h_faccessat(int d, const char *p, int m, int f) {
    if (payloadFor(p)) return r_faccessat(d, payloadPathFor(p), m, f);
    if (hidePath(p) && r_fstatat && r_fstatat(d, p, NULL, 0) != 0) { errno = ENOENT; return -1; }
    return r_faccessat(d, p, m, f);
}
static int h_getattrlist(const char *p, void *a, void *b, size_t s, unsigned long o) {
    if (payloadFor(p)) { LOG(@"C getattrlist [%s] %s", caller(), p); return r_getattrlist(payloadPathFor(p), a, b, s, o); }
    if (hidePath(p)) { struct stat st; if (r_stat && r_stat(p, &st) != 0) { errno = ENOENT; return -1; } }
    return r_getattrlist(p, a, b, s, o);
}
static int h_fgetattrlist(int fd, const char *p, void *a, void *b, size_t s, unsigned long o) {
    return r_fgetattrlist(fd, p, a, b, s, o);
}
static struct dirent *h_readdir(DIR *d) {
    struct dirent *e = r_readdir(d);
    while (e && hideName(e->d_name)) e = r_readdir(d);
    return e;
}
static struct dirent *h_readdir_i64(DIR *d) {
    if (!r_readdir_i64) return h_readdir(d);
    struct dirent *e = r_readdir_i64(d);
    while (e && hideName(e->d_name)) e = r_readdir_i64(d);
    return e;
}

/* ============ dyld hiding ============ */
static inline uint32_t realIdx(uint32_t i) { return (i < gOwnIndex) ? i : i + 1; }
static uint32_t h_imgcount(void) { uint32_t c = r_imgcount(); return c ? c - 1 : 0; }
static const char *h_imgname(uint32_t i) {
    if (i >= h_imgcount()) return NULL;
    if (realIdx(i) == gOwnIndex) return gMainPath;
    return r_imgname(realIdx(i));
}
static const mach_header_t *h_imghdr(uint32_t i) {
    if (i >= h_imgcount()) return NULL;
    if (realIdx(i) == gOwnIndex) return (const mach_header_t *)gMainBase;
    return r_imghdr(realIdx(i));
}
static intptr_t h_imgslide(uint32_t i) {
    if (i >= h_imgcount()) return 0;
    if (realIdx(i) == gOwnIndex) return _dyld_get_image_vmaddr_slide(gOwnIndex);
    return r_imgslide(realIdx(i));
}
static const mach_header_t *h_imgcontaining(const void *a) {
    const mach_header_t *h = r_imgcontaining(a);
    if ((void *)h == gOwnBase) return (const mach_header_t *)gMainBase;
    return h;
}
static int h_dladdr(const void *a, Dl_info *info) {
    int r = r_dladdr(a, info);
    if (r && info && (void *)info->dli_fbase == gOwnBase) {
        info->dli_fbase = gMainBase; info->dli_fname = gMainPath;
        info->dli_sname = NULL; info->dli_saddr = NULL;
    }
    return r;
}

/* ============ codesign ============ */
static int h_csops(pid_t pid, unsigned int ops, void *addr, size_t size) {
    int r = r_csops(pid, ops, addr, size);
    if (r == 0 && ops == CS_OPS_STATUS && addr && size >= sizeof(uint32_t)) {
        uint32_t *f = (uint32_t *)addr; uint32_t o = *f;
        *f = (o | CS_VALID_) & ~CS_DEBUGGED_;
        if (o != *f) LOG(@"CSOPS %08x -> %08x", o, *f);
    }
    return r;
}
static int h_csopsat(pid_t pid, unsigned int ops, void *addr, size_t size, void *tok) {
    int r = r_csopsat(pid, ops, addr, size, tok);
    if (r == 0 && ops == CS_OPS_STATUS && addr && size >= sizeof(uint32_t)) {
        uint32_t *f = (uint32_t *)addr; uint32_t o = *f;
        *f = (o | CS_VALID_) & ~CS_DEBUGGED_;
        if (o != *f) LOG(@"CSOPSAT %08x -> %08x", o, *f);
    }
    return r;
}

/* ============ security ============ */
static OSStatus h_scv(SecStaticCodeRef c, SecCSFlags f, SecRequirementRef q) {
    if (!p_scv) return 0;
    OSStatus s = p_scv(c, f, q);
    if (s) LOG(@"SEC static %d -> forced", (int)s);
    return 0;
}
static OSStatus h_scve(SecStaticCodeRef c, SecCSFlags f, SecRequirementRef q, CFErrorRef *e) {
    if (!p_scve) return 0;
    OSStatus s = p_scve(c, f, q, e);
    if (s) { LOG(@"SEC staticE %d -> forced", (int)s); if (e) *e = NULL; }
    return 0;
}
static OSStatus h_codevalid(SecCodeRef c, SecCSFlags f, SecRequirementRef q) {
    if (!p_codevalid) return 0;
    OSStatus s = p_codevalid(c, f, q);
    if (s) LOG(@"SEC code %d -> forced", (int)s);
    return 0;
}
static OSStatus h_scinfo(SecCodeRef c, SecCSFlags f, CFDictionaryRef *info) {
    OSStatus s = p_scinfo ? p_scinfo(c, f, info) : -1;
    if (s == 0 && info && *info) return 0;
    NSString *bid = [[NSBundle mainBundle] bundleIdentifier] ?: @"app";
    NSDictionary *fake = @{
        (__bridge NSString *)(kIdent && *kIdent ? *kIdent : CFSTR("identifier")) : bid,
        (__bridge NSString *)(kFlags && *kFlags ? *kFlags : CFSTR("flags")) : @(0),
    };
    if (info) *info = (__bridge_retained CFDictionaryRef)fake;
    return 0;
}
static CFTypeRef h_ent(SecTaskRef t, CFStringRef ent, CFErrorRef *e) {
    CFTypeRef v = p_ent ? p_ent(t, ent, e) : NULL;
    if (v) return v;
    if (ent && CFEqual(ent, CFSTR("get-task-allow"))) return kCFBooleanTrue;
    return NULL;
}
static CFStringRef h_signid(SecTaskRef t, CFErrorRef *e) {
    CFStringRef v = p_signid ? p_signid(t, e) : NULL;
    if (v) return v;
    return (__bridge CFStringRef)([[NSBundle mainBundle] bundleIdentifier] ?: @"app");
}

/* ============ fishhook ============ */
struct rebinding { const char *name; void *replacement; void **replaced; };
struct rebindings_entry { size_t n; struct rebinding *reb; struct rebindings_entry *next; };
static struct rebindings_entry *gHead = NULL;

#define MAXSLOT 640
static void **gSlot[MAXSLOT];
static void *gWant[MAXSLOT];
static int gSlotN = 0;
#define MAXSWZ 32
static struct { Class c; SEL s; IMP imp; BOOL cls; } gSwz[MAXSWZ];
static int gSwzN = 0;

static void prepend(struct rebinding r[], size_t n) {
    struct rebindings_entry *e = malloc(sizeof(*e));
    if (!e) return;
    e->reb = malloc(sizeof(struct rebinding) * n);
    if (!e->reb) { free(e); return; }
    memcpy(e->reb, r, sizeof(struct rebinding) * n);
    e->n = n; e->next = gHead; gHead = e;
}
static BOOL writable(void *addr, size_t len) {
    if (!addr || !len) return NO;
    size_t pg = (size_t)getpagesize();
    uintptr_t s = (uintptr_t)addr & ~(pg - 1);
    uintptr_t e = ((uintptr_t)addr + len + pg - 1) & ~(pg - 1);
    return vm_protect(mach_task_self(), (vm_address_t)s, e - s, false,
                      VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) == KERN_SUCCESS;
}
static int rebindSection(struct rebindings_entry *head, section_t *sec, intptr_t slide,
                         nlist_t *symtab, char *strtab, uint32_t *indirect, uint32_t nindirect) {
    if (!sec || !symtab || !strtab || !indirect) return 0;
    if (!sec->size || sec->size % sizeof(void *)) return 0;
    uint32_t idx = sec->reserved1, cnt = (uint32_t)(sec->size / sizeof(void *));
    if (idx + cnt > nindirect) return 0;
    void **slots = (void **)(sec->addr + slide);
    if (!writable(slots, sec->size)) { LOG(@"  mprotect FAIL %s", sec->sectname); return 0; }
    int hits = 0;
    for (uint32_t i = 0; i < cnt; i++) {
        uint32_t si = indirect[idx + i];
        if (si == INDIRECT_SYMBOL_ABS || si == INDIRECT_SYMBOL_LOCAL ||
            si == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) continue;
        char *name = strtab + symtab[si].n_un.n_strx;
        for (struct rebindings_entry *e = head; e; e = e->next) {
            for (size_t j = 0; j < e->n; j++) {
                if (strcmp(name, e->reb[j].name) != 0) continue;
                if (slots[i] != e->reb[j].replacement) {
                    if (e->reb[j].replaced) *(e->reb[j].replaced) = slots[i];
                    slots[i] = e->reb[j].replacement;
                    if (gSlotN < MAXSLOT) { gSlot[gSlotN] = &slots[i]; gWant[gSlotN] = e->reb[j].replacement; gSlotN++; }
                    hits++;
                }
                goto next;
            }
        }
    next:;
    }
    return hits;
}
static int rebindImage(struct rebindings_entry *head, const mach_header_t *hdr, intptr_t slide) {
    if (!hdr || hdr->magic != MH_MAGIC_64) return 0;
    segment_command_t *le = NULL; struct symtab_command *st = NULL; struct dysymtab_command *dy = NULL;
    uintptr_t cur = (uintptr_t)hdr + sizeof(mach_header_t);
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        segment_command_t *sc = (segment_command_t *)cur;
        if (sc->cmdsize < sizeof(struct load_command)) break;
        if (sc->cmd == LC_SEGMENT_64 && !strcmp(sc->segname, SEG_LINKEDIT)) le = sc;
        else if (sc->cmd == LC_SYMTAB) st = (struct symtab_command *)sc;
        else if (sc->cmd == LC_DYSYMTAB) dy = (struct dysymtab_command *)sc;
        cur += sc->cmdsize;
    }
    if (!le || !st || !dy || !dy->nindirectsyms) return 0;
    uintptr_t lb = slide + le->vmaddr - le->fileoff;
    nlist_t *sym = (nlist_t *)(lb + st->symoff);
    char *str = (char *)(lb + st->stroff);
    uint32_t *ind = (uint32_t *)(lb + dy->indirectsymoff);
    int hits = 0;
    cur = (uintptr_t)hdr + sizeof(mach_header_t);
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        segment_command_t *sc = (segment_command_t *)cur;
        if (sc->cmdsize < sizeof(struct load_command)) break;
        if (sc->cmd == LC_SEGMENT_64 &&
            (!strcmp(sc->segname, SEG_DATA) || !strcmp(sc->segname, "__DATA_CONST") || !strcmp(sc->segname, "__AUTH_CONST"))) {
            section_t *s = (section_t *)(cur + sizeof(segment_command_t));
            for (uint32_t j = 0; j < sc->nsects; j++) {
                uint32_t ty = s[j].flags & SECTION_TYPE;
                if (ty == S_LAZY_SYMBOL_POINTERS || ty == S_NON_LAZY_SYMBOL_POINTERS)
                    hits += rebindSection(head, &s[j], slide, sym, str, ind, dy->nindirectsyms);
            }
        }
        cur += sc->cmdsize;
    }
    return hits;
}
static int hideLoadCommand(const mach_header_t *hdr) {
    if (!hdr || !gOwnName[0]) return 0;
    int n = 0;
    uintptr_t cur = (uintptr_t)hdr + sizeof(mach_header_t);
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        struct load_command *lc = (struct load_command *)cur;
        if (lc->cmdsize < sizeof(struct load_command)) break;
        if (lc->cmd == LC_LOAD_DYLIB || lc->cmd == LC_LOAD_WEAK_DYLIB) {
            struct dylib_command *dc = (struct dylib_command *)lc;
            const char *nm = (const char *)lc + dc->dylib.name.offset;
            if (strstr(nm, gOwnName) && writable(lc, lc->cmdsize)) {
                uint32_t sz = lc->cmdsize;
                lc->cmd = LC_UUID; lc->cmdsize = sizeof(struct uuid_command);
                memset((uint8_t *)lc + 8, 0, sz - 8);
                n++;
            }
        }
        cur += lc->cmdsize;
    }
    return n;
}
static int installHooks(void) {
    struct rebinding r[64]; size_t rn = 0;
#define ADD(name, rep, var) do { r[rn].name = (name); r[rn].replacement = (void *)(rep); r[rn].replaced = (void **)&(var); rn++; } while (0)
    ADD("_open", h_open, r_open);
    ADD("_open$NOCANCEL", h_open_nc, r_open_nc);
    ADD("_openat", h_openat, r_openat);
    ADD("_fopen", h_fopen, r_fopen);
    ADD("_close", h_close, r_close);
    ADD("_unlink", h_unlink, r_unlink);
    ADD("_unlinkat", h_unlinkat, r_unlinkat);
    ADD("_rename", h_rename, r_rename);
    ADD("_renameat", h_renameat, r_renameat);
    ADD("_remove", h_remove, r_remove);
    ADD("_stat", h_stat, r_stat);
    ADD("_lstat", h_lstat, r_lstat);
    ADD("_fstatat", h_fstatat, r_fstatat);
    ADD("_fstat", h_fstat, r_fstat);
    ADD("_access", h_access, r_access);
    ADD("_faccessat", h_faccessat, r_faccessat);
    ADD("_getattrlist", h_getattrlist, r_getattrlist);
    ADD("_fgetattrlist", h_fgetattrlist, r_fgetattrlist);
    ADD("_readdir", h_readdir, r_readdir);
    ADD("_readdir$INODE64", h_readdir_i64, r_readdir_i64);
    ADD("_dyld_image_count", h_imgcount, r_imgcount);
    ADD("_dyld_get_image_name", h_imgname, r_imgname);
    ADD("_dyld_get_image_header", h_imghdr, r_imghdr);
    ADD("_dyld_get_image_vmaddr_slide", h_imgslide, r_imgslide);
    ADD("_dyld_get_image_header_containing_address", h_imgcontaining, r_imgcontaining);
    ADD("dladdr", h_dladdr, r_dladdr);

    r_open_dp = REAL("open_dprotected_np");
    if (r_open_dp) ADD("_open_dprotected_np", h_open_dp, r_open_dp);

    if (r_csops) ADD("csops", h_csops, r_csops);
    if (r_csopsat) ADD("csops_audittoken", h_csopsat, r_csopsat);
    if (p_scv) ADD("SecStaticCodeCheckValidity", h_scv, p_scv);
    if (p_scve) ADD("SecStaticCodeCheckValidityWithErrors", h_scve, p_scve);
    if (p_codevalid) ADD("SecCodeCheckValidity", h_codevalid, p_codevalid);
    if (p_scinfo) ADD("SecCodeCopySigningInformation", h_scinfo, p_scinfo);
    if (p_ent) ADD("SecTaskCopyValueForEntitlement", h_ent, p_ent);
    if (p_signid) ADD("SecTaskCopySigningIdentifier", h_signid, p_signid);
#undef ADD

    prepend(r, rn);
    uint32_t cnt = _dyld_image_count(); if (cnt > 1024) cnt = 1024;
    int total = 0, imgs = 0, hidden = 0;
    for (uint32_t i = 0; i < cnt; i++) {
        const mach_header_t *hdr = (const mach_header_t *)_dyld_get_image_header(i);
        if (!hdr || (void *)hdr == gOwnBase) continue;
        if (hdr->flags & MH_DYLIB_IN_CACHE) continue;
        int h = rebindImage(gHead, hdr, _dyld_get_image_vmaddr_slide(i));
        if (h) { total += h; imgs++; LOG(@"  hit[%u]=%s +%d", i, _dyld_get_image_name(i), h); }
        hidden += hideLoadCommand(hdr);
    }
    LOG(@"hooks images=%d pointers=%d hidden=%d", imgs, total, hidden);
    return total;
}
static int repair(void) {
    int f = 0;
    for (int i = 0; i < gSlotN; i++) {
        if (!gSlot[i] || !gWant[i] || *gSlot[i] == gWant[i]) continue;
        if (writable(gSlot[i], sizeof(void *))) { *gSlot[i] = gWant[i]; f++; }
    }
    for (int i = 0; i < gSwzN; i++) {
        Method m = gSwz[i].cls ? class_getClassMethod(gSwz[i].c, gSwz[i].s) : class_getInstanceMethod(gSwz[i].c, gSwz[i].s);
        if (m && method_getImplementation(m) != gSwz[i].imp) { method_setImplementation(m, gSwz[i].imp); f++; }
    }
    return f;
}

/* ============ objc layer ============ */
static id (*oDataFile)(id, SEL, NSString *);
static id nDataFile(id self, SEL _cmd, NSString *path) {
    if (payloadFor(path.fileSystemRepresentation)) {
        LOG(@"O dataWithContentsOfFile [%s] %@", caller(), path.lastPathComponent);
        return oDataFile(self, _cmd, [payloadDir() stringByAppendingPathComponent:path.lastPathComponent]);
    }
    return oDataFile(self, _cmd, path);
}
static id (*oInitFile)(id, SEL, NSString *);
static id nInitFile(id self, SEL _cmd, NSString *path) {
    if (payloadFor(path.fileSystemRepresentation))
        return oInitFile(self, _cmd, [payloadDir() stringByAppendingPathComponent:path.lastPathComponent]);
    return oInitFile(self, _cmd, path);
}
static id (*oHandleRead)(id, SEL, NSString *);
static id nHandleRead(id self, SEL _cmd, NSString *path) {
    if (payloadFor(path.fileSystemRepresentation)) {
        LOG(@"O fileHandleForReading [%s] %@", caller(), path.lastPathComponent);
        return oHandleRead(self, _cmd, [payloadDir() stringByAppendingPathComponent:path.lastPathComponent]);
    }
    return oHandleRead(self, _cmd, path);
}
static id (*oAttrs)(id, SEL, NSString *, NSError **);
static id nAttrs(id self, SEL _cmd, NSString *path, NSError **e) {
    if (payloadFor(path.fileSystemRepresentation)) {
        LOG(@"O attributesOfItem [%s] %@", caller(), path.lastPathComponent);
        return oAttrs(self, _cmd, [payloadDir() stringByAppendingPathComponent:path.lastPathComponent], e);
    }
    return oAttrs(self, _cmd, path, e);
}
static id (*oList)(id, SEL, NSString *, NSError **);
static id nList(id self, SEL _cmd, NSString *path, NSError **e) {
    NSArray *a = oList(self, _cmd, path, e);
    if (!a) return a;
    NSMutableArray *m = [NSMutableArray arrayWithCapacity:a.count];
    for (NSString *s in a) if (!hideName(s.UTF8String)) [m addObject:s];
    return m;
}
static BOOL (*oExists)(id, SEL, NSString *);
static BOOL nExists(id self, SEL _cmd, NSString *path) {
    if (hidePath(path.fileSystemRepresentation)) {
        struct stat st;
        return r_stat && r_stat(path.fileSystemRepresentation, &st) == 0;
    }
    return oExists(self, _cmd, path);
}
static void swz(Class c, SEL s, IMP n, void **o) {
    Method m = class_getInstanceMethod(c, s);
    if (!m) return;
    *o = (void *)method_getImplementation(m);
    method_setImplementation(m, n);
    if (gSwzN < MAXSWZ) { gSwz[gSwzN].c = c; gSwz[gSwzN].s = s; gSwz[gSwzN].imp = n; gSwz[gSwzN].cls = NO; gSwzN++; }
}
static void swzc(Class c, SEL s, IMP n, void **o) {
    Method m = class_getClassMethod(c, s);
    if (!m) return;
    *o = (void *)method_getImplementation(m);
    method_setImplementation(m, n);
    if (gSwzN < MAXSWZ) { gSwz[gSwzN].c = c; gSwz[gSwzN].s = s; gSwz[gSwzN].imp = n; gSwz[gSwzN].cls = YES; gSwzN++; }
}

/* ============ reports ============ */
static NSData *aes(NSData *in, CCOperation op) {
    if (!in.length) return in;
    size_t n = 0;
    NSMutableData *o = [NSMutableData dataWithLength:in.length + kCCBlockSizeAES128];
    CCCrypt(op, kCCAlgorithmAES, kCCOptionPKCS7Padding, KEY, strlen(KEY), IV,
            in.bytes, in.length, o.mutableBytes, o.length, &n);
    o.length = n; return o;
}
static NSData *b64d(NSString *s){ return [[NSData alloc] initWithBase64EncodedString:s options:NSDataBase64DecodingIgnoreUnknownCharacters]; }
static NSString *b64e(NSData *d){ return [d base64EncodedStringWithOptions:0]; }
static NSData *cleanProto(NSData *in) {
    const uint8_t *b = in.bytes; NSUInteger n = in.length, i = 0;
    NSMutableData *out = [NSMutableData data];
    while (i < n) {
        NSUInteger t0 = i; uint64_t tag = 0; int sh = 0; uint8_t c;
        do { if (i>=n) return in; c=b[i++]; tag |= (uint64_t)(c&0x7F)<<sh; sh+=7; } while (c&0x80);
        uint64_t f = tag>>3; int w = tag&7;
        if (w==2) {
            NSUInteger l0=i; uint64_t len=0; sh=0;
            do { if (i>=n) return in; c=b[i++]; len |= (uint64_t)(c&0x7F)<<sh; sh+=7; } while (c&0x80);
            if (i+len > n) return in;
            [out appendBytes:b+t0 length:(i-t0)];
            if (f==3 || f==4 || f==7) { out.length -= (i-l0); uint8_t z = 0; [out appendBytes:&z length:1]; i += len; }
            else { [out appendBytes:b+i length:len]; i += len; }
        } else if (w==0) {
            while (i<n && (b[i]&0x80)) i++;
            if (i>=n) return in;
            i++; [out appendBytes:b+t0 length:(i-t0)];
        } else if (w==5) { if(i+4>n) return in; [out appendBytes:b+t0 length:(i+4-t0)]; i+=4; }
        else if (w==1) { if(i+8>n) return in; [out appendBytes:b+t0 length:(i+8-t0)]; i+=8; }
        else return in;
    }
    return out;
}
static NSData *cleanReport(NSData *body) {
    NSString *s = [[NSString alloc] initWithData:body encoding:NSUTF8StringEncoding];
    id obj = [NSJSONSerialization JSONObjectWithData:body options:0 error:NULL];
    BOOL enc = NO;
    if (!obj && s) {
        NSData *p = aes(b64d(s), kCCDecrypt);
        if (p) { obj = [NSJSONSerialization JSONObjectWithData:p options:0 error:NULL]; enc = YES; }
    }
    if (![obj isKindOfClass:[NSDictionary class]]) return body;
    NSMutableDictionary *m = [obj mutableCopy];
    m[@"nRoot"]=@0; m[@"nSimu"]=@0; m[@"nAccel"]=@0; m[@"nDebug"]=@0;
    m[@"nModify"]=@0; m[@"nRepack"]=@0; m[@"nResign"]=@0; m[@"jb"]=@0; m[@"thSigMatch"]=@1;
    m[@"h"]=@"00770007d45fe15664db57df30274f5c49daaa04f276be030f20686e673c833b";
    NSData *j = [NSJSONSerialization dataWithJSONObject:m options:0 error:NULL];
    if (!enc) return j;
    NSData *ct = aes(j, kCCEncrypt);
    return [[b64e(ct) dataUsingEncoding:NSUTF8StringEncoding] mutableCopy] ?: body;
}
static void (*oSetBody)(id, SEL, NSData *);
static void nSetBody(id self, SEL _cmd, NSData *b) {
    @try {
        NSString *u = [[(NSURLRequest *)self URL] absoluteString];
        if (b.length > 40) {
            if ([u containsString:@"dataReportIosPv"]) b = cleanReport(b);
            else if ([u containsString:@"CheckHackBehavior"]) {
                NSData *p = aes(b64d([[NSString alloc] initWithData:b encoding:NSUTF8StringEncoding]), kCCDecrypt);
                if (p) b = [[b64e(aes(cleanProto(p), kCCEncrypt)) dataUsingEncoding:NSUTF8StringEncoding] mutableCopy];
            }
        }
    } @catch (NSException *e) {}
    oSetBody(self, _cmd, b);
}
static void (*oSetURL)(id, SEL, NSURL *);
static void nSetURL(id self, SEL _cmd, NSURL *u) {
    @try {
        if (u && gSeenURLs.count < 600) {
            NSString *s = u.absoluteString;
            if (s.length > 150) s = [s substringToIndex:150];
            if (![gSeenURLs containsObject:s] && ![s containsString:@"gameassetbundles"]) {
                [gSeenURLs addObject:s];
                LOG(@"URL %@", s);
            }
        }
    } @catch (NSException *e) {}
    oSetURL(self, _cmd, u);
}
static void logResp(NSString *url, NSData *d) {
    @try {
        if (!d.length) { LOG(@"RESP %@ empty", url.lastPathComponent); return; }
        NSData *p = aes(b64d([[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding]), kCCDecrypt);
        NSString *t = p ? [[NSString alloc] initWithData:p encoding:NSUTF8StringEncoding] : nil;
        if (!t) t = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
        if (t.length > 400) t = [t substringToIndex:400];
        LOG(@"RESP %@ = %@", url.lastPathComponent, t ?: @"<bin>");
    } @catch (NSException *e) {}
}
typedef void (^DTBlock)(NSData *, NSURLResponse *, NSError *);
static id (*oDataTask)(id, SEL, NSURLRequest *, DTBlock);
static id nDataTask(id self, SEL _cmd, NSURLRequest *req, DTBlock done) {
    NSString *u = req.URL.absoluteString;
    if (done && u && ([u containsString:@"CheckHackBehavior"] || [u containsString:@"dataReport"] || [u containsString:@"Hack"])) {
        DTBlock w = ^(NSData *d, NSURLResponse *r, NSError *e) {
            @try { logResp(u, d); } @catch (NSException *x) {}
            done(d, r, e);
        };
        return oDataTask(self, _cmd, req, w);
    }
    return oDataTask(self, _cmd, req, done);
}

/* ============ watchdog ============ */
static void enforce(void) {
    @autoreleasepool {
        if (!gPayN || !r_stat) return;
        for (int i = 0; i < gPayN; i++) {
            char p[PATH_MAX];
            snprintf(p, sizeof(p), "%s/%s", cacheDir().fileSystemRepresentation, gPayName[i]);
            struct stat st;
            if (r_stat(p, &st) == 0 && (NSUInteger)st.st_size == gPayData[i].length) continue;
            LOG(@"enforce %s", gPayName[i]);
            restorePath(p);
        }
    }
}
static int gTicks = 0;
static void tick(void) {
    gTicks++;
    enforce();
    if (gTicks % 10 == 0) { int f = repair(); if (f) LOG(@"repair fixed=%d", f); }
    int64_t d = (gTicks < 120) ? 200000000LL : 2000000000LL;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, d), dispatch_get_global_queue(0, 0), ^{ tick(); });
}

__attribute__((constructor)) static void boot(void) {
    gMainBase = (void *)_dyld_get_image_header(0);
    const char *mn = _dyld_get_image_name(0);
    if (mn) strlcpy(gMainPath, mn, PATH_MAX);

    Dl_info me; dladdr((void *)&boot, &me);
    gOwnBase = me.dli_fbase;
    uint32_t c0 = _dyld_image_count();
    for (uint32_t i = 0; i < c0; i++)
        if ((void *)_dyld_get_image_header(i) == gOwnBase) { gOwnIndex = i; break; }
    if (me.dli_fname) {
        const char *b = strrchr(me.dli_fname, '/');
        strlcpy(gOwnName, b ? b + 1 : me.dli_fname, sizeof(gOwnName));
    }

    r_open = REAL("open"); r_open_nc = REAL("open$NOCANCEL"); r_openat = REAL("openat");
    r_fopen = REAL("fopen"); r_close = REAL("close");
    r_unlink = REAL("unlink"); r_unlinkat = REAL("unlinkat");
    r_rename = REAL("rename"); r_renameat = REAL("renameat"); r_remove = REAL("remove");
    r_stat = REAL("stat"); r_lstat = REAL("lstat"); r_fstatat = REAL("fstatat"); r_fstat = REAL("fstat");
    r_access = REAL("access"); r_faccessat = REAL("faccessat");
    r_getattrlist = REAL("getattrlist"); r_fgetattrlist = REAL("fgetattrlist");
    r_readdir = REAL("readdir"); r_readdir_i64 = REAL("readdir$INODE64");
    r_imgcount = REAL("_dyld_image_count"); r_imgname = REAL("_dyld_get_image_name");
    r_imghdr = REAL("_dyld_get_image_header"); r_imgslide = REAL("_dyld_get_image_vmaddr_slide");
    r_imgcontaining = REAL("_dyld_get_image_header_containing_address");
    r_dladdr = REAL("dladdr");
    r_csops = ANY("csops"); r_csopsat = ANY("csops_audittoken");
    p_scv = ANY("SecStaticCodeCheckValidity");
    p_scve = ANY("SecStaticCodeCheckValidityWithErrors");
    p_codevalid = ANY("SecCodeCheckValidity");
    p_scinfo = ANY("SecCodeCopySigningInformation");
    p_ent = ANY("SecTaskCopyValueForEntitlement");
    p_signid = ANY("SecTaskCopySigningIdentifier");
    kIdent = ANY("kSecCodeInfoIdentifier");
    kFlags = ANY("kSecCodeInfoFlags");

    loadPayloads();
    [[NSFileManager defaultManager] createDirectoryAtPath:payloadDir() withIntermediateDirectories:YES attributes:nil error:NULL];
    [[NSFileManager defaultManager] createDirectoryAtPath:origDir() withIntermediateDirectories:YES attributes:nil error:NULL];
    gSeenURLs = [NSMutableSet set];

    LOG(@"hooks: begin own=%u", gOwnIndex);
    int total = installHooks();
    LOG(@"hooks: done total=%d", total);

    swzc([NSData class], @selector(dataWithContentsOfFile:), (IMP)nDataFile, (void **)&oDataFile);
    swz([NSData class], @selector(initWithContentsOfFile:), (IMP)nInitFile, (void **)&oInitFile);
    swzc([NSFileHandle class], @selector(fileHandleForReadingAtPath:), (IMP)nHandleRead, (void **)&oHandleRead);
    swz([NSFileManager class], @selector(attributesOfItemAtPath:error:), (IMP)nAttrs, (void **)&oAttrs);
    swz([NSFileManager class], @selector(contentsOfDirectoryAtPath:error:), (IMP)nList, (void **)&oList);
    swz([NSFileManager class], @selector(fileExistsAtPath:), (IMP)nExists, (void **)&oExists);

    Method m = class_getInstanceMethod(objc_getClass("NSMutableURLRequest"), @selector(setHTTPBody:));
    oSetBody = (void *)method_getImplementation(m);
    method_setImplementation(m, (IMP)nSetBody);
    m = class_getInstanceMethod(objc_getClass("NSMutableURLRequest"), @selector(setURL:));
    oSetURL = (void *)method_getImplementation(m);
    method_setImplementation(m, (IMP)nSetURL);

    Class s = objc_getClass("NSURLSession");
    if (s) {
        m = class_getInstanceMethod(s, @selector(dataTaskWithRequest:completionHandler:));
        if (m) { oDataTask = (void *)method_getImplementation(m); method_setImplementation(m, (IMP)nDataTask); }
    }

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 300000000LL), dispatch_get_global_queue(0, 0), ^{ tick(); });
}
