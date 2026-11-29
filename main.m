#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <CommonCrypto/CommonCryptor.h>
#import <sys/stat.h>
#import <stdarg.h>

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
static void fixPerms(NSString *p){ chmod(p.fileSystemRepresentation, 0644); }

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

static NSData *payloadFor(NSString *path) {
    if (!path || !gPayloads.count) return nil;
    if (![path containsString:@"contentcache"]) return nil;
    return gPayloads[path.lastPathComponent];
}

/* ---------- write / create hooks ---------- */
static BOOL (*oWriteAtom)(id, SEL, NSString *, BOOL);
static BOOL nWriteAtom(id self, SEL _cmd, NSString *path, BOOL aux) {
    NSData *p = payloadFor(path);
    if (p) {
        LOG(@"writeToFile %@ (%lu -> %lu)", path.lastPathComponent, (unsigned long)[(NSData*)self length], (unsigned long)p.length);
        BOOL r = oWriteAtom(p, @selector(writeToFile:atomically:), path, aux);
        fixPerms(path);
        return r;
    }
    return oWriteAtom(self, _cmd, path, aux);
}

static BOOL (*oWriteOpt)(id, SEL, NSString *, NSDataWritingOptions, NSError **);
static BOOL nWriteOpt(id self, SEL _cmd, NSString *path, NSDataWritingOptions o, NSError **e) {
    NSData *p = payloadFor(path);
    if (p) { LOG(@"writeToFile:opt %@", path.lastPathComponent); BOOL r = oWriteOpt(p, @selector(writeToFile:options:error:), path, o, e); fixPerms(path); return r; }
    return oWriteOpt(self, _cmd, path, o, e);
}

static BOOL (*oWriteURLOpt)(id, SEL, NSURL *, NSDataWritingOptions, NSError **);
static BOOL nWriteURLOpt(id self, SEL _cmd, NSURL *u, NSDataWritingOptions o, NSError **e) {
    NSData *p = payloadFor(u.path);
    if (p) { LOG(@"writeToURL %@", u.lastPathComponent); BOOL r = oWriteURLOpt(p, @selector(writeToURL:options:error:), u, o, e); fixPerms(u.path); return r; }
    return oWriteURLOpt(self, _cmd, u, o, e);
}

static BOOL (*oCreateFile)(id, SEL, NSString *, NSData *, NSDictionary *);
static BOOL nCreateFile(id self, SEL _cmd, NSString *path, NSData *c, NSDictionary *a) {
    NSData *p = payloadFor(path);
    if (p) { LOG(@"createFileAtPath %@", path.lastPathComponent); BOOL r = oCreateFile(self, _cmd, path, p, a); fixPerms(path); return r; }
    return oCreateFile(self, _cmd, path, c, a);
}

/* ---------- read hooks ---------- */
static id (*oInitFile)(id, SEL, NSString *);
static id nInitFile(id self, SEL _cmd, NSString *path) {
    NSData *p = payloadFor(path);
    if (p) return oInitFile(self, _cmd, [payloadDir() stringByAppendingPathComponent:path.lastPathComponent]);
    return oInitFile(self, _cmd, path);
}

static id (*oInitFileOpt)(id, SEL, NSString *, NSDataReadingOptions, NSError **);
static id nInitFileOpt(id self, SEL _cmd, NSString *path, NSDataReadingOptions o, NSError **e) {
    NSData *p = payloadFor(path);
    if (p) return oInitFileOpt(self, _cmd, [payloadDir() stringByAppendingPathComponent:path.lastPathComponent], o, e);
    return oInitFileOpt(self, _cmd, path, o, e);
}

static id (*oDataFile)(id, SEL, NSString *);
static id nDataFile(id self, SEL _cmd, NSString *path) {
    NSData *p = payloadFor(path);
    if (p) return oDataFile(self, _cmd, [payloadDir() stringByAppendingPathComponent:path.lastPathComponent]);
    return oDataFile(self, _cmd, path);
}

/* ---------- move / remove ---------- */
static BOOL (*oMove)(id, SEL, NSString *, NSString *, NSError **);
static BOOL nMove(id self, SEL _cmd, NSString *a, NSString *b, NSError **e) {
    BOOL r = oMove(self, _cmd, a, b, e);
    if (r) { NSData *p = payloadFor(b); if (p) { LOG(@"move -> %@", b.lastPathComponent); oWriteAtom(p, @selector(writeToFile:atomically:), b, YES); fixPerms(b); } }
    return r;
}

static BOOL (*oRemove)(id, SEL, NSString *, NSError **);
static BOOL nRemove(id self, SEL _cmd, NSString *p, NSError **e) {
    if ([p containsString:@"contentcache"]) LOG(@"remove %@", p.lastPathComponent);
    return oRemove(self, _cmd, p, e);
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
            if (f==3 || f==4 || f==7) {
                out.length -= (i-l0);
                uint8_t z = 0; [out appendBytes:&z length:1];
                i += len;
            } else { [out appendBytes:b+i length:len]; i += len; }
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
        if (!gPayloads.count) return;
        NSString *dir = cacheDir();
        [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:NULL];
        for (NSString *n in gPayloads) {
            NSData *want = gPayloads[n];
            NSString *p = [dir stringByAppendingPathComponent:n];
            NSData *cur = oDataFile([NSData class], @selector(dataWithContentsOfFile:), p);
            if (cur && cur.length == want.length && [cur isEqualToData:want]) continue;
            LOG(@"enforce %@ %@ -> %lu", n, cur ? @(cur.length) : @"missing", (unsigned long)want.length);
            oWriteAtom(want, @selector(writeToFile:atomically:), p, YES);
            fixPerms(p);
        }
    }
}

static int gTicks = 0;
static void tick(void) {
    gTicks++;
    enforce();
    int64_t d = (gTicks < 80) ? 250000000LL : 2000000000LL;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, d), dispatch_get_global_queue(0, 0), ^{ tick(); });
}

__attribute__((constructor)) static void boot(void) {
    loadPayloads();
    [[NSFileManager defaultManager] createDirectoryAtPath:payloadDir() withIntermediateDirectories:YES attributes:nil error:NULL];

    Method m;
    m = class_getInstanceMethod(objc_getClass("NSMutableURLRequest"), @selector(setHTTPBody:));
    oSetBody = (void *)method_getImplementation(m);
    method_setImplementation(m, (IMP)nSetBody);

    m = class_getInstanceMethod([NSData class], @selector(writeToFile:atomically:));
    oWriteAtom = (void *)method_getImplementation(m);
    method_setImplementation(m, (IMP)nWriteAtom);

    m = class_getInstanceMethod([NSData class], @selector(writeToFile:options:error:));
    oWriteOpt = (void *)method_getImplementation(m);
    method_setImplementation(m, (IMP)nWriteOpt);

    m = class_getInstanceMethod([NSData class], @selector(writeToURL:options:error:));
    oWriteURLOpt = (void *)method_getImplementation(m);
    method_setImplementation(m, (IMP)nWriteURLOpt);

    m = class_getInstanceMethod([NSFileManager class], @selector(createFileAtPath:contents:attributes:));
    oCreateFile = (void *)method_getImplementation(m);
    method_setImplementation(m, (IMP)nCreateFile);

    m = class_getInstanceMethod([NSFileManager class], @selector(moveItemAtPath:toPath:error:));
    oMove = (void *)method_getImplementation(m);
    method_setImplementation(m, (IMP)nMove);

    m = class_getInstanceMethod([NSFileManager class], @selector(removeItemAtPath:error:));
    oRemove = (void *)method_getImplementation(m);
    method_setImplementation(m, (IMP)nRemove);

    m = class_getInstanceMethod([NSData class], @selector(initWithContentsOfFile:));
    oInitFile = (void *)method_getImplementation(m);
    method_setImplementation(m, (IMP)nInitFile);

    m = class_getInstanceMethod([NSData class], @selector(initWithContentsOfFile:options:error:));
    oInitFileOpt = (void *)method_getImplementation(m);
    method_setImplementation(m, (IMP)nInitFileOpt);

    m = class_getClassMethod([NSData class], @selector(dataWithContentsOfFile:));
    oDataFile = (void *)method_getImplementation(m);
    method_setImplementation(m, (IMP)nDataFile);

    LOG(@"boot ok, home=%@", home());
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 300000000LL), dispatch_get_global_queue(0, 0), ^{ tick(); });
}
