#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <CommonCrypto/CommonCryptor.h>
#import <sys/stat.h>
#import <sys/mman.h>
#import <fcntl.h>
#import <unistd.h>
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

/* ---------- originals ---------- */
static int   (*r_open)(const char *, int, ...);
static int   (*r_open_nc)(const char *, int, ...);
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

/* ---------- fishhook ---------- */
struct rebinding { const char *name; void *replacement; void **replaced; };
struct rebindings_entry { size_t n; struct rebinding *reb; struct rebindings_entry *next; };
static struct rebindings_entry *gHead = NULL;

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
    kern_return_t k = vm_protect(mach_task_self(), (vm_address_t)s, e - s, false,
                                 VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    return k == KERN_SUCCESS;
}

static int rebindSection(struct rebindings_entry *head, section_t *sec, intptr_t slide,
                         nlist_t *symtab, char *strtab, uint32_t *indirect, uint32_t nindirect) {
    if (!sec || !symtab || !strtab || !indirect) return 0;
    if (sec->size == 0 || sec->size % sizeof(void *) != 0) return 0;
    uint32_t idx = sec->reserved1;
    uint32_t cnt = (uint32_t)(sec->size / sizeof(void *));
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
    segment_command_t *linkedit = NULL;
    struct symtab_command *symtab = NULL;
    struct dysymtab_command *dysym = NULL;

    uintptr_t cur = (uintptr_t)hdr + sizeof(mach_header_t);
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        segment_command_t *sc = (segment_command_t *)cur;
        if (sc->cmdsize < sizeof(struct load_command)) break;
        if (sc->cmd == LC_SEGMENT_64 && strcmp(sc->segname, SEG_LINKEDIT) == 0) linkedit = sc;
        else if (sc->cmd == LC_SYMTAB) symtab = (struct symtab_command *)sc;
        else if (sc->cmd == LC_DYSYMTAB) dysym = (struct dysymtab_command *)sc;
        cur += sc->cmdsize;
    }
    if (!linkedit || !symtab || !dysym || !dysym->nindirectsyms) return 0;

    uintptr_t lb = slide + linkedit->vmaddr - linkedit->fileoff;
    nlist_t *sym = (nlist_t *)(lb + symtab->symoff);
    char *str = (char *)(lb + symtab->stroff);
    uint32_t *ind = (uint32_t *)(lb + dysym->indirectsymoff);

    int hits = 0;
    cur = (uintptr_t)hdr + sizeof(mach_header_t);
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        segment_command_t *sc = (segment_command_t *)cur;
        if (sc->cmdsize < sizeof(struct load_command)) break;
        if (sc->cmd == LC_SEGMENT_64) {
            if (!strcmp(sc->segname, SEG_DATA) || !strcmp(sc->segname, "__DATA_CONST") ||
                !strcmp(sc->segname, "__AUTH_CONST")) {
                section_t *s = (section_t *)(cur + sizeof(segment_command_t));
                for (uint32_t j = 0; j < sc->nsects; j++) {
                    uint32_t ty = s[j].flags & SECTION_TYPE;
                    if (ty == S_LAZY_SYMBOL_POINTERS || ty == S_NON_LAZY_SYMBOL_POINTERS)
                        hits += rebindSection(head, &s[j], slide, sym, str, ind, dysym->nindirectsyms);
                }
            }
        }
        cur += sc->cmdsize;
    }
    return hits;
}

static int installHooks(void) {
    struct rebinding r[] = {
        { "_open",        (void *)h_open,     (void **)&r_open },
        { "_open$NOCANCEL",(void *)h_open_nc, (void **)&r_open_nc },
        { "_openat",      (void *)h_openat,   (void **)&r_openat },
        { "_fopen",       (void *)h_fopen,    (void **)&r_fopen },
        { "_close",       (void *)h_close,    (void **)&r_close },
        { "_unlink",      (void *)h_unlink,   (void **)&r_unlink },
        { "_unlinkat",    (void *)h_unlinkat, (void **)&r_unlinkat },
        { "_rename",      (void *)h_rename,   (void **)&r_rename },
        { "_renameat",    (void *)h_renameat, (void **)&r_renameat },
        { "_remove",      (void *)h_remove,   (void **)&r_remove },
        { "_stat",        (void *)h_stat,     (void **)&r_stat },
        { "_lstat",       (void *)h_lstat,    (void **)&r_lstat },
        { "_fstatat",     (void *)h_fstatat,  (void **)&r_fstatat },
    };
    prepend(r, sizeof(r) / sizeof(r[0]));

    Dl_info me; dladdr((void *)&installHooks, &me);
    uint32_t cnt = _dyld_image_count();
    if (cnt > 1024) cnt = 1024;
    int total = 0, imgs = 0;

    for (uint32_t i = 0; i < cnt; i++) {
        const mach_header_t *hdr = (const mach_header_t *)_dyld_get_image_header(i);
        if (!hdr || (void *)hdr == me.dli_fbase) continue;
        if (hdr->flags & MH_DYLIB_IN_CACHE) continue;
        int h = rebindImage(gHead, hdr, _dyld_get_image_vmaddr_slide(i));
        if (h) { total += h; imgs++; LOG(@"  hit[%u]=%s +%d", i, _dyld_get_image_name(i), h); }
    }
    LOG(@"hooks images=%d pointers=%d", imgs, total);
    return total;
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

    LOG(@"hooks: begin");
    int total = installHooks();
    LOG(@"hooks: done total=%d", total);

    Method m = class_getInstanceMethod(objc_getClass("NSMutableURLRequest"), @selector(setHTTPBody:));
    oSetBody = (void *)method_getImplementation(m);
    method_setImplementation(m, (IMP)nSetBody);

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 300000000LL), dispatch_get_global_queue(0, 0), ^{ tick(); });
}
