#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <CommonCrypto/CommonCryptor.h>
#import <sys/stat.h>
#import <fcntl.h>
#import <unistd.h>
#import <stdio.h>
#import <string.h>
#import <stdarg.h>
#import <limits.h>
#import <pthread.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>

static const char *KEY = "Yg&tc%DEuh6%Zc^8";
static const char *IV  = "6oyZDr22E3ychjM%";

static NSString *home(void){ return NSHomeDirectory(); }
static NSString *cacheDir(void){ return [home() stringByAppendingPathComponent:@"Documents/contentcache/Compulsory/ios/gameassetbundles"]; }
static NSString *payloadDir(void){ return [home() stringByAppendingPathComponent:@"Documents/FFPayload"]; }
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

static NSDictionary<NSString*, NSData*> *gPayloads = nil;
static pthread_mutex_t gLock = PTHREAD_MUTEX_INITIALIZER;

static void *libsys(void) { static void *h = NULL; if (!h) h = dlopen("/usr/lib/libSystem.B.dylib", RTLD_NOW); return h; }
static void *REAL(const char *s) { void *h = libsys(); return h ? dlsym(h, s) : NULL; }

static int   (*r_open)(const char *, int, ...);
static int   (*r_open_nc)(const char *, int, ...);
static int   (*r_openat)(int, const char *, int, ...);
static int   (*r_openat_nc)(int, const char *, int, ...);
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

static volatile int gHit = 0;

/* ---------- symbol table lookup ---------- */
static void *symAddr(const char *name) {
    char want[128];
    snprintf(want, sizeof(want), "_%s", name);
    uint32_t cnt = _dyld_image_count();
    for (uint32_t i = 0; i < cnt; i++) {
        const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (!mh || mh->magic != MH_MAGIC_64) continue;
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        const uint8_t *base = (const uint8_t *)mh;
        const struct symtab_command *st = NULL;
        const uint8_t *cmd = base + sizeof(struct mach_header_64);
        for (uint32_t c = 0; c < mh->ncmds; c++) {
            const struct load_command *lc = (const struct load_command *)cmd;
            if (lc->cmdsize < sizeof(struct load_command)) break;
            if (lc->cmd == LC_SYMTAB) { st = (const struct symtab_command *)lc; break; }
            cmd += lc->cmdsize;
        }
        if (!st || !st->symoff || !st->stroff) continue;
        const struct nlist_64 *nl = (const struct nlist_64 *)(base + st->symoff);
        const char *str = (const char *)(base + st->stroff);
        for (uint32_t s = 0; s < st->nsyms; s++) {
            if (!nl[s].n_un.n_strx) continue;
            if (!(nl[s].n_type & N_SECT) || !(nl[s].n_type & N_EXT)) continue;
            if (strcmp(str + nl[s].n_un.n_strx, want) != 0) continue;
            return (void *)(nl[s].n_value + slide);
        }
    }
    return NULL;
}

/* ---------- payloads ---------- */
static void loadPayloads(void) {
    NSMutableDictionary *m = [NSMutableDictionary dictionary];
    NSArray *names = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:payloadDir() error:NULL];
    for (NSString *n in names) {
        if ([n hasPrefix:@"."]) continue;
        NSData *d = [NSData dataWithContentsOfFile:[payloadDir() stringByAppendingPathComponent:n]];
        if (d.length) m[n] = d;
    }
    gPayloads = [m copy];
    LOG(@"payloads=%lu", (unsigned long)gPayloads.count);
    for (NSString *k in gPayloads) LOG(@"  -> %@ (%lu bytes)", k, (unsigned long)[gPayloads[k] length]);
}
static NSData *payloadFor(const char *path) {
    if (!path || !gPayloads.count) return nil;
    NSString *p = @(path);
    if (![p containsString:@"contentcache"]) return nil;
    return gPayloads[p.lastPathComponent];
}
static const char *payloadPathFor(const char *path) {
    return [payloadDir() stringByAppendingPathComponent:@(path).lastPathComponent].fileSystemRepresentation;
}

/* ---------- fd tracking ---------- */
#define MAXFD 192
static int gFd[MAXFD];
static char gFdPath[MAXFD][PATH_MAX];

static void trackFd(int fd, const char *p) {
    if (fd < 0 || fd >= MAXFD) return;
    pthread_mutex_lock(&gLock);
    gFd[fd] = 1; strlcpy(gFdPath[fd], p, PATH_MAX);
    pthread_mutex_unlock(&gLock);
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
    NSData *d = gPayloads[@(path).lastPathComponent];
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

/* ---------- handlers ---------- */
static int h_open(const char *p, int flags, ...) {
    gHit = 1;
    mode_t mode = 0;
    if (flags & O_CREAT) { va_list a; va_start(a, flags); mode = (mode_t)va_arg(a, int); va_end(a); }
    if (!payloadFor(p)) return r_open(p, flags, mode);
    if (flags & (O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND)) {
        if (flags & O_EXCL) flags &= ~O_EXCL;
        LOG(@"C open W %s", p);
        int fd = r_open(p, flags, mode);
        if (fd >= 0) trackFd(fd, p);
        return fd;
    }
    LOG(@"C open R %s", p);
    return r_open(payloadPathFor(p), flags, mode);
}
static int h_open_nc(const char *p, int flags, ...) {
    gHit = 1;
    mode_t mode = 0;
    if (flags & O_CREAT) { va_list a; va_start(a, flags); mode = (mode_t)va_arg(a, int); va_end(a); }
    if (!payloadFor(p) || !r_open_nc) return r_open_nc(p, flags, mode);
    if (flags & (O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND)) {
        if (flags & O_EXCL) flags &= ~O_EXCL;
        int fd = r_open_nc(p, flags, mode);
        if (fd >= 0) trackFd(fd, p);
        return fd;
    }
    return r_open_nc(payloadPathFor(p), flags, mode);
}
static int h_openat(int d, const char *p, int flags, ...) {
    gHit = 1;
    mode_t mode = 0;
    if (flags & O_CREAT) { va_list a; va_start(a, flags); mode = (mode_t)va_arg(a, int); va_end(a); }
    if (!payloadFor(p)) return r_openat(d, p, flags, mode);
    if (flags & (O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND)) {
        if (flags & O_EXCL) flags &= ~O_EXCL;
        int fd = r_openat(d, p, flags, mode);
        if (fd >= 0) trackFd(fd, p);
        return fd;
    }
    return r_openat(d, payloadPathFor(p), flags, mode);
}
static FILE *h_fopen(const char *p, const char *m) {
    gHit = 1;
    if (!payloadFor(p)) return r_fopen(p, m);
    if (strpbrk(m, "wa+")) return r_fopen(p, m);
    return r_fopen(payloadPathFor(p), m);
}
static int h_close(int fd) {
    char path[PATH_MAX];
    if (untrackFd(fd, path)) { int r = r_close(fd); restoreAsync(path); return r; }
    return r_close(fd);
}
static int h_unlink(const char *p) { int r = r_unlink(p); if (payloadFor(p)) { LOG(@"C unlink %s", p); restoreAsync(p); } return r; }
static int h_unlinkat(int d, const char *p, int f) { int r = r_unlinkat(d, p, f); if (payloadFor(p)) restoreAsync(p); return r; }
static int h_rename(const char *a, const char *b) { int r = r_rename(a, b); if (payloadFor(b)) { LOG(@"C rename -> %s", b); restoreAsync(b); } return r; }
static int h_renameat(int da, const char *a, int db, const char *b) { int r = r_renameat(da, a, db, b); if (payloadFor(b)) restoreAsync(b); return r; }
static int h_remove(const char *p) { int r = r_remove(p); if (payloadFor(p)) restoreAsync(p); return r; }
static int h_stat(const char *p, struct stat *st) { if (payloadFor(p)) return r_stat(payloadPathFor(p), st); return r_stat(p, st); }
static int h_lstat(const char *p, struct stat *st) { if (payloadFor(p)) return r_lstat(payloadPathFor(p), st); return r_lstat(p, st); }
static int h_fstatat(int d, const char *p, struct stat *st, int f) { if (payloadFor(p)) return r_fstatat(d, payloadPathFor(p), st, f); return r_fstatat(d, p, st, f); }

/* ---------- interpose ---------- */
struct dyld_interpose_tuple { const void *replacement; const void *replacee; };
typedef void (*interpose_fn)(const struct mach_header *, const struct dyld_interpose_tuple *, size_t);

static int scanPointers(const struct mach_header_64 *mh, intptr_t slide,
                        const struct dyld_interpose_tuple *t, size_t n) {
    int hits = 0;
    const uint8_t *cmd = (const uint8_t *)(mh + 1);
    for (uint32_t c = 0; c < mh->ncmds; c++) {
        const struct segment_command_64 *sc = (const struct segment_command_64 *)cmd;
        if (sc->cmdsize < sizeof(struct segment_command_64)) break;
        if (sc->cmd == LC_SEGMENT_64) {
            const struct section_64 *sec = (const struct section_64 *)(sc + 1);
            for (uint32_t s = 0; s < sc->nsects; s++) {
                if (strcmp(sec[s].sectname, "__la_symbol_ptr") &&
                    strcmp(sec[s].sectname, "__got") &&
                    strcmp(sec[s].sectname, "__auth_got")) continue;
                uint64_t *p = (uint64_t *)(sec[s].addr + slide);
                size_t k = sec[s].size / sizeof(uint64_t);
                for (size_t j = 0; j < k; j++) {
                    uint64_t v = p[j];
                    for (size_t x = 0; x < n; x++) {
                        uint64_t want = (uint64_t)t[x].replacement;
                        if (v == want) { hits++; break; }
                        if (!(v & (1ULL << 63))) {
                            uint64_t off = (uint64_t)(want - (uint64_t)mh) & 0xFFFFFFFFFULL;
                            if ((v & 0xFFFFFFFFFULL) == off) { hits++; break; }
                        }
                    }
                }
            }
        }
        cmd += sc->cmdsize;
    }
    return hits;
}

static void applyInterpose(void) {
    interpose_fn fn = (interpose_fn)dlsym(RTLD_DEFAULT, "dyld_dynamic_interpose");
    if (!fn) { LOG(@"dyld_dynamic_interpose MISSING"); return; }

    struct dyld_interpose_tuple t[16]; size_t n = 0;
#define ADD(sym, rep, var) do { \
    void *o = symAddr(sym); if (!o) o = REAL(sym); \
    if (o) { var = (void *)o; t[n].replacement = (void *)(rep); t[n].replacee = o; n++; } \
} while (0)
    ADD("open", h_open, r_open);
    ADD("open$NOCANCEL", h_open_nc, r_open_nc);
    ADD("openat", h_openat, r_openat);
    ADD("fopen", h_fopen, r_fopen);
    ADD("close", h_close, r_close);
    ADD("unlink", h_unlink, r_unlink);
    ADD("unlinkat", h_unlinkat, r_unlinkat);
    ADD("rename", h_rename, r_rename);
    ADD("renameat", h_renameat, r_renameat);
    ADD("remove", h_remove, r_remove);
    ADD("stat", h_stat, r_stat);
    ADD("lstat", h_lstat, r_lstat);
    ADD("fstatat", h_fstatat, r_fstatat);
#undef ADD
    LOG(@"tuples=%zu", n);
    if (!n) return;

    Dl_info di; dladdr((void *)&applyInterpose, &di);
    uint32_t cnt = _dyld_image_count();
    int done = 0, hits = 0;
    for (uint32_t i = 0; i < cnt; i++) {
        const struct mach_header *mh = _dyld_get_image_header(i);
        if (!mh) continue;
        fn(mh, t, n);
        done++;
        int h = scanPointers((const struct mach_header_64 *)mh, _dyld_get_image_vmaddr_slide(i), t, n);
        if (h) { hits += h; LOG(@"hit image[%u]=%s +%d", i, _dyld_get_image_name(i), h); }
    }
    LOG(@"patched images=%d ownbase=%p pointers=%d", done, di.dli_fbase, hits);
}

/* ---------- report cleaning ---------- */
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

/* ---------- watchdog ---------- */
static void enforce(void) {
    @autoreleasepool {
        if (!gPayloads.count || !r_stat) return;
        for (NSString *n in gPayloads) {
            NSString *p = [cacheDir() stringByAppendingPathComponent:n];
            struct stat st;
            if (r_stat(p.fileSystemRepresentation, &st) == 0 && (NSUInteger)st.st_size == [gPayloads[n] length]) continue;
            LOG(@"enforce %@", n);
            restorePath(p.fileSystemRepresentation);
        }
    }
}
static int gTicks = 0;
static void tick(void) {
    gTicks++;
    enforce();
    int64_t d = (gTicks < 120) ? 200000000LL : 2000000000LL;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, d), dispatch_get_global_queue(0, 0), ^{ tick(); });
}

__attribute__((constructor)) static void boot(void) {
    loadPayloads();
    [[NSFileManager defaultManager] createDirectoryAtPath:payloadDir() withIntermediateDirectories:YES attributes:nil error:NULL];

    applyInterpose();

    Method m = class_getInstanceMethod(objc_getClass("NSMutableURLRequest"), @selector(setHTTPBody:));
    oSetBody = (void *)method_getImplementation(m);
    method_setImplementation(m, (IMP)nSetBody);

    gHit = 0;
    int fd = open(logPath().fileSystemRepresentation, O_RDONLY);
    if (fd >= 0) close(fd);
    LOG(@"selftest=%@", gHit ? @"ACTIVE" : @"INACTIVE");

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 300000000LL), dispatch_get_global_queue(0, 0), ^{ tick(); });
}
