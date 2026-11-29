#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <CommonCrypto/CommonCryptor.h>

static const char *KEY = "Yg&tc%DEuh6%Zc^8";
static const char *IV  = "6oyZDr22E3ychjM%";
static NSString *DIR = @"/var/mobile/Containers/Data/Application/225D6E80-D350-4A7B-850C-818070D1684E/Documents/contentcache/Compulsory/ios/gameassetbundles";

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

@interface FFCache : NSURLProtocol @end
@implementation FFCache
+ (NSString *)p:(NSURLRequest *)r { return [DIR stringByAppendingPathComponent:r.URL.lastPathComponent]; }
+ (BOOL)canInitWithRequest:(NSURLRequest *)r {
    if ([NSURLProtocol propertyForKey:@"FFC" inRequest:r]) return NO;
    if (![r.URL.absoluteString containsString:@"gameassetbundles"]) return NO;
    return [[NSFileManager defaultManager] fileExistsAtPath:[self p:r]];
}
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)r { return r; }
- (void)startLoading {
    NSData *d = [NSData dataWithContentsOfFile:[FFCache p:self.request]];
    if (!d) { [self.client URLProtocol:self didFailWithError:[NSError errorWithDomain:@"FFC" code:1 userInfo:nil]]; return; }
    NSHTTPURLResponse *r = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:200
        HTTPVersion:@"HTTP/1.1" headerFields:@{@"Content-Length":@(d.length).stringValue}];
    [self.client URLProtocol:self didReceiveResponse:r cacheStoragePolicy:NSURLCacheStorageNotAllowed];
    [self.client URLProtocol:self didLoadData:d];
    [self.client URLProtocolDidFinishLoading:self];
}
- (void)stopLoading {}
@end

__attribute__((constructor)) static void boot(void) {
    Method m = class_getInstanceMethod(objc_getClass("NSMutableURLRequest"), @selector(setHTTPBody:));
    oSetBody = (void *)method_getImplementation(m);
    method_setImplementation(m, (IMP)nSetBody);
    [NSURLProtocol registerClass:[FFCache class]];
}
