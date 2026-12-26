/* iCloud authentication adapter for OS X 10.7–10.9.
 * Loaded at request time by the C rewriter, never by Security's constructor.
 * Manual retain/release + GC support are intentional (System Preferences uses GC).
 */
#import <Foundation/Foundation.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <IOKit/IOKitLib.h>
#include <dlfcn.h>
#include <syslog.h>
#include <signal.h>
#include <unistd.h>
#include <zlib.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/crypto.h>
#include "aquatransport_config.h"
#include "aquatransport_gsa_crypto.h"
#include "aquatransport_gsa_mail.h"
#include "aquatransport_findmy.inc"

static NSString *const AQHandled = @"AquaTransportGSAHandled";
static NSString *const AQErrorDomain = @"AquaTransport.iCloud";
static NSString *const AQClient = @"<MacBookPro13,2> <macOS;13.1;22C65> <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>";
static NSOperationQueue *AQQueue;
static NSMutableDictionary *AQPending;

static id aq_dict(id v) { return [v isKindOfClass:[NSDictionary class]] ? v : nil; }
static NSString *aq_string(id v) { return [v isKindOfClass:[NSString class]] && [v length] ? v : nil; }
static NSData *aq_data(id v) { return [v isKindOfClass:[NSData class]] ? v : nil; }
static NSError *aq_error(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:AQErrorDomain code:code
                          userInfo:[NSDictionary dictionaryWithObject:message forKey:NSLocalizedDescriptionKey]];
}
static NSDictionary *aq_plist(NSData *d) {
    if (![d length]) return nil;
    return aq_dict([NSPropertyListSerialization propertyListWithData:d options:0 format:NULL error:NULL]);
}
static NSData *aq_encode(id d) {
    return [NSPropertyListSerialization dataWithPropertyList:d format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL];
}
/* IDSProfileAuthenticationMessage travels as a gzip-compressed plist. Decode
 * only this bounded request body, never a stream or arbitrary content encoding. */
static NSDictionary *aq_request_plist(NSURLRequest *req) {
    NSData *data = [req HTTPBody];
    if ([req HTTPBodyStream] || ![data length] || [data length] > 1024*1024) return nil;
    NSString *encoding = [[req valueForHTTPHeaderField:@"Content-Encoding"] lowercaseString];
    if (![encoding length] || [encoding isEqual:@"identity"]) return aq_plist(data);
    if (![encoding isEqual:@"gzip"]) return nil;
    z_stream stream; memset(&stream, 0, sizeof stream);
    if (inflateInit2(&stream, 16 + MAX_WBITS) != Z_OK) return nil;
    NSMutableData *plain = [NSMutableData dataWithLength:1024*1024+1];
    stream.next_in = (Bytef *)[data bytes]; stream.avail_in = (uInt)[data length];
    stream.next_out = [plain mutableBytes]; stream.avail_out = (uInt)[plain length];
    int status = inflate(&stream, Z_FINISH);
    NSDictionary *body = nil;
    if (status == Z_STREAM_END && !stream.avail_in && stream.total_out <= 1024*1024) {
        [plain setLength:stream.total_out]; body = aq_plist(plain);
    }
    inflateEnd(&stream);
    OPENSSL_cleanse([plain mutableBytes], [plain length]);
    return body;
}
static NSString *aq_base64(NSData *d) {
    if (!d || [d length] > 1024*1024) return nil;
    NSMutableData *out = [NSMutableData dataWithLength:4*(([d length]+2)/3)+1];
    int n = EVP_EncodeBlock([out mutableBytes], [d bytes], (int)[d length]);
    return [[[NSString alloc] initWithBytes:[out bytes] length:n encoding:NSASCIIStringEncoding] autorelease];
}
/* A request identifier, as Apple's own clients send with one. This adapter's exchange does
 * not send it; the Safari setup helper, which includes this file, names a temporary file
 * with it. */
__attribute__((unused))
static NSString *aq_request_uuid(void) {
    CFUUIDRef uuid = CFUUIDCreate(NULL); if (!uuid) return nil;
    CFStringRef value = CFUUIDCreateString(NULL, uuid); CFRelease(uuid);
    if (!value) return nil;
    NSString *result = [NSString stringWithString:[(NSString *)value uppercaseString]];
    CFRelease(value); return result;
}
static NSString *aq_basic(NSString *user, NSString *password) {
    return [@"Basic " stringByAppendingString:aq_base64([[NSString stringWithFormat:@"%@:%@", user, password] dataUsingEncoding:NSUTF8StringEncoding])];
}
static NSArray *aq_credentials(NSURLRequest *req) {
    if ([[req HTTPBody] length] > 1024*1024) return nil;
    NSString *auth = [req valueForHTTPHeaderField:@"Authorization"];
    if ([[auth lowercaseString] hasPrefix:@"basic "]) {
        NSData *ascii = [[auth substringFromIndex:6] dataUsingEncoding:NSASCIIStringEncoding];
        NSUInteger n = [ascii length];
        if (!n || n > 16384 || n%4) return nil;
        const unsigned char *in = [ascii bytes];
        NSMutableData *out = [NSMutableData dataWithLength:n];
        int len = EVP_DecodeBlock([out mutableBytes], in, (int)n);
        if (len < 0) return nil;
        if (in[n-1] == '=') len--;
        if (n > 1 && in[n-2] == '=') len--;
        NSString *decoded = [[[NSString alloc] initWithBytes:[out bytes] length:len encoding:NSUTF8StringEncoding] autorelease];
        OPENSSL_cleanse([out mutableBytes], [out length]);
        if (!decoded) return nil;
        NSRange colon = [decoded rangeOfString:@":"];
        if (colon.location != NSNotFound && colon.location && colon.location+1 < [decoded length])
            return [NSArray arrayWithObjects:[decoded substringToIndex:colon.location], [decoded substringFromIndex:colon.location+1], nil];
    }
    NSDictionary *body = aq_request_plist(req);
    NSString *u = aq_string([body objectForKey:@"apple-id"]) ?: aq_string([body objectForKey:@"username"]);
    NSString *p = aq_string([body objectForKey:@"password"]);
    return u && p ? [NSArray arrayWithObjects:u, p, nil] : nil;
}
static BOOL aq_setup_url(NSURL *url) {
    return [[[url scheme] lowercaseString] isEqual:@"https"] &&
        [[[url host] lowercaseString] isEqual:@"setup.icloud.com"] &&
        (![url port] || [[url port] intValue] == 443) && ![url user] && ![url password];
}
static BOOL aq_ids_url(NSURL *url) {
    NSString *host = [[url host] lowercaseString];
    return [[[url scheme] lowercaseString] isEqual:@"https"] &&
        ([host isEqual:@"profile.ess.apple.com"] || [host isEqual:@"service.ess.apple.com"]) &&
        (![url port] || [[url port] intValue] == 443) && ![url user] && ![url password] &&
        ![url query] && ![url fragment] &&
        [[url path] isEqual:@"/WebObjects/VCProfileService.woa/wa/authenticateUser"];
}
static BOOL aq_login_url(NSURL *url) {
    if (!aq_setup_url(url)) return NO;
    NSString *p = [url path];
    return [p isEqual:@"/setup/login_or_create_account"] ||
           [p isEqual:@"/setup/iosbuddy/loginDelegates"] ||
           [p isEqual:@"/setup/authenticate/$APPLE_ID$"] ||
           ([p hasPrefix:@"/setup/authenticate/"] && [p length] > [@"/setup/authenticate/" length]);
}
static BOOL aq_settings_request(NSURLRequest *req, NSArray *credentials) {
    if (!aq_setup_url([req URL]) || ![[[req URL] path] isEqual:@"/setup/get_account_settings"] ||
        ![[[req valueForHTTPHeaderField:@"Authorization"] lowercaseString] hasPrefix:@"basic "] ||
        [credentials count] != 2) return NO;
    NSString *dsid = [credentials objectAtIndex:0], *token = [credentials objectAtIndex:1];
    /* Modern MME tokens require device authentication on subsequent refreshes.
     * These are DSID/token requests, never another password/SRP exchange.
     * Apple issued E-prefixed tokens through 2026-09-09; since 2026-09-13 the
     * password-equivalent exchange returns U-prefixed tokens instead, and both
     * spellings need the same device-authenticated refresh handling. */
    return [dsid length] && ([token hasPrefix:@"E"] || [token hasPrefix:@"U"]) &&
        [dsid rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789"] invertedSet]].location == NSNotFound;
}

@interface AQGSAProtocol : NSURLProtocol {
    BOOL stopped;
    NSThread *clientThread;
}
- (BOOL)isStopped;
- (void)work;
- (void)deliver:(NSDictionary *)result;
@end

/* A bounded, cancellable transport. No redirects, cookies, credential storage,
 * automatic authentication retries, or trust exceptions. All I/O is on the worker. */
@interface AQGSAWire : NSObject <NSURLConnectionDelegate> {
@public
    NSMutableData *body;
    NSHTTPURLResponse *response;
    NSError *failure;
    BOOL done;
}
@end
@implementation AQGSAWire
- (id)init { if ((self = [super init])) body = [[NSMutableData alloc] init]; return self; }
- (void)dealloc { [body release]; [response release]; [failure release]; [super dealloc]; }
- (NSURLRequest *)connection:(NSURLConnection *)c willSendRequest:(NSURLRequest *)r redirectResponse:(NSURLResponse *)redirect {
    if (redirect) { failure = [aq_error(2, @"Authentication redirect refused.") retain]; done = YES; [c cancel]; return nil; }
    return r;
}
- (BOOL)connectionShouldUseCredentialStorage:(NSURLConnection *)c { return NO; }
- (void)connection:(NSURLConnection *)c didReceiveAuthenticationChallenge:(NSURLAuthenticationChallenge *)challenge {
    if ([[[challenge protectionSpace] authenticationMethod] isEqual:NSURLAuthenticationMethodServerTrust])
        [[challenge sender] performDefaultHandlingForAuthenticationChallenge:challenge];
    else [[challenge sender] continueWithoutCredentialForAuthenticationChallenge:challenge];
}
- (NSCachedURLResponse *)connection:(NSURLConnection *)c willCacheResponse:(NSCachedURLResponse *)r { return nil; }
- (void)connection:(NSURLConnection *)c didReceiveResponse:(NSURLResponse *)r {
    if (![r isKindOfClass:[NSHTTPURLResponse class]]) {
        failure = [aq_error(3, @"Expected an HTTP response.") retain]; done = YES; [c cancel]; return;
    }
    [response release]; response = [(NSHTTPURLResponse *)r retain]; [body setLength:0];
}
- (void)connection:(NSURLConnection *)c didReceiveData:(NSData *)d {
    if ([body length]+[d length] > 4*1024*1024) {
        failure = [aq_error(4, @"Authentication response exceeded the size limit.") retain]; done = YES; [c cancel];
    } else [body appendData:d];
}
- (void)connection:(NSURLConnection *)c didFailWithError:(NSError *)e { [failure release]; failure = [e retain]; done = YES; }
- (void)connectionDidFinishLoading:(NSURLConnection *)c { done = YES; }
@end

static NSData *aq_send(AQGSAProtocol *owner, NSMutableURLRequest *req, NSHTTPURLResponse **response, NSError **error) {
    if ([owner isStopped]) { *error = aq_error(NSUserCancelledError, @"Sign-in cancelled."); return nil; }
    [NSURLProtocol setProperty:[NSNumber numberWithBool:YES] forKey:AQHandled inRequest:req];
    [req setCachePolicy:NSURLRequestReloadIgnoringLocalCacheData];
    [req setHTTPShouldHandleCookies:NO]; [req setTimeoutInterval:30];
    AQGSAWire *wire = [[[AQGSAWire alloc] init] autorelease];
    NSURLConnection *c = [[NSURLConnection alloc] initWithRequest:req delegate:wire startImmediately:NO];
    if (!c) { *error = aq_error(5, @"Could not start authentication request."); return nil; }
    [c scheduleInRunLoop:[NSRunLoop currentRunLoop] forMode:NSDefaultRunLoopMode]; [c start];
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:30];
    while (!wire->done && ![owner isStopped] && [deadline timeIntervalSinceNow] > 0)
        [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
    [c cancel]; [c release];
    /* Whatever came back is reported, success or not: a caller that has to tell "no answer
     * at all" from "answered, then the body failed" reads the response beside the error,
     * and the device provisioning cooldown depends on that distinction (PR #5 review). */
    if (response) *response = wire->response;
    if (!wire->done) { *error = aq_error([owner isStopped] ? NSUserCancelledError : NSURLErrorTimedOut, @"Authentication cancelled or timed out."); return nil; }
    if (wire->failure) { *error = wire->failure; return nil; }
    if (!wire->response) { *error = aq_error(3, @"Missing HTTP response."); return nil; }
    return wire->body;
}

static NSDictionary *aq_json_anisette(NSData *d, NSError **error) {
    NSDictionary *json = aq_dict([NSJSONSerialization JSONObjectWithData:d options:0 error:NULL]);
    if (!json) { *error = aq_error(11, @"The anisette server did not return a JSON dictionary."); return nil; }
    NSMutableDictionary *headers = [NSMutableDictionary dictionary];
    /* A provider cannot supply credentials, endpoints or arbitrary protocol fields. */
    for (NSString *key in [NSArray arrayWithObjects:@"X-Apple-I-MD", @"X-Apple-I-MD-M", @"X-Apple-I-MD-LU",
            @"X-Apple-I-MD-RINFO", @"X-Mme-Device-Id", @"X-Apple-I-SRL-NO", @"X-MMe-Client-Info", nil]) {
        id raw = [json objectForKey:key];
        if ([key isEqual:@"X-Apple-I-MD-RINFO"] && [raw isKindOfClass:[NSNumber class]]) raw = [raw stringValue];
        NSString *v = aq_string(raw);
        if (v && [v length] <= 16384 && [v rangeOfCharacterFromSet:[NSCharacterSet controlCharacterSet]].location == NSNotFound)
            [headers setObject:v forKey:key];
    }
    return headers;
}

static NSDictionary *aq_remote_anisette(AQGSAProtocol *owner, NSMutableURLRequest *req, NSError **error) {
    NSHTTPURLResponse *r = nil;
    NSData *d = aq_send(owner, req, &r, error);
    if (!d) return nil;
    if ([r statusCode] != 200) {
        *error = aq_error(11, [NSString stringWithFormat:@"The anisette server returned HTTP %ld.", (long)[r statusCode]]); return nil;
    }
    return aq_json_anisette(d, error);
}

/* The helper's last stderr lines go to the system log when it fails: a wrapper's own
 * diagnosis -- an ssh refusal, a missing key -- is otherwise lost with the pipe. */
static void aq_log_helper_stderr(NSData *errNote) {
    if (!errNote || ![errNote length]) return;
    NSString *s = [[NSString alloc] initWithData:errNote encoding:NSUTF8StringEncoding];
    if (!s) s = [[[NSString alloc] initWithData:errNote encoding:NSISOLatin1StringEncoding] autorelease];
    if (!s) return;
    syslog(LOG_NOTICE, "AquaTransport anisette helper stderr: %s",
        [[s stringByReplacingOccurrencesOfString:@"\n" withString:@" | "] UTF8String]);
    [s release];
}

/* A local helper named by an exec: line in gsa-anisette-url.txt replaces the
 * HTTP provider: the adapter launches it, reads the same JSON dictionary from
 * stdout, and applies the same field whitelist. The helper is an absolute
 * executable path with nothing else on the line -- a config line is not a
 * shell, and the documented form is a one-line wrapper (an ssh forced command
 * that mints anisette on another Mac, so no server or tunnel runs anywhere).
 * Launching is direct, output is capped, a hung helper is killed at the same
 * 30-second bound the HTTP path enforces, and a stopped request abandons the
 * wait at once rather than holding the serial queue. */
static NSDictionary *aq_exec_anisette(AQGSAProtocol *owner, NSString *cmd, NSError **error) {
    if ([cmd length] < 2 || ![cmd hasPrefix:@"/"] ||
        [cmd rangeOfCharacterFromSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]].location != NSNotFound) {
        *error = aq_error(10, @"The anisette helper must be an absolute path with no arguments; use a wrapper script."); return nil;
    }
    NSTask *task = [[[NSTask alloc] init] autorelease];
    NSPipe *pipe = [NSPipe pipe];
    NSPipe *errPipe = [NSPipe pipe];
    [task setLaunchPath:cmd];
    [task setArguments:[NSArray array]];
    [task setStandardOutput:pipe];
    /* stderr has a pipe of its own: a wrapper that logs there (ssh's "Permission denied",
     * for one) must not corrupt the JSON on stdout. Its last lines are kept, bounded, for
     * the system log when the helper fails (PR #5 review, 2026-12-26). */
    [task setStandardError:errPipe];
    [task setEnvironment:[NSDictionary dictionary]];
    @try { [task launch]; }
    @catch (NSException *e) { *error = aq_error(10, @"The anisette helper could not be launched."); return nil; }

    NSMutableData *out = [[[NSMutableData alloc] initWithCapacity:4096] autorelease];
    NSMutableData *errNote = [[[NSMutableData alloc] init] autorelease];
    __block BOOL done = NO, overflow = NO;
    dispatch_semaphore_t eof = dispatch_semaphore_create(0), errEof = dispatch_semaphore_create(0);
    [[pipe fileHandleForReading] setReadabilityHandler:^(NSFileHandle *h) {
        NSData *chunk = [h availableData];
        if ([chunk length]) {
            if ([out length]+[chunk length] <= 64*1024) [out appendData:chunk];
            else overflow = YES;          /* over the cap is a failure, never a truncation */
        } else {
            [h setReadabilityHandler:nil];
            done = YES;
            dispatch_semaphore_signal(eof);
        }
    }];
    [[errPipe fileHandleForReading] setReadabilityHandler:^(NSFileHandle *h) {
        NSData *chunk = [h availableData];
        if ([chunk length]) {
            @synchronized (errNote) {
                NSUInteger room = 1024 - [errNote length];
                if (room) [errNote appendData:[chunk subdataWithRange:NSMakeRange(0, MIN([chunk length], room))]];
            }
        } else {
            [h setReadabilityHandler:nil];
            dispatch_semaphore_signal(errEof);
        }
    }];
    /* Wait in slices so a cancelled request is noticed immediately instead of
     * blocking the serial authentication queue for the full bound. */
    NSTimeInterval deadline = [NSDate timeIntervalSinceReferenceDate] + 30.0;
    BOOL complete = NO, stopped = NO;
    while (!complete) {
        stopped = [owner isStopped];
        if (stopped) break;
        if (dispatch_semaphore_wait(eof, dispatch_time(DISPATCH_TIME_NOW, 250LL*NSEC_PER_MSEC))) {
            if ([NSDate timeIntervalSinceReferenceDate] >= deadline) break;
            continue;
        }
        complete = done;
    }
    if (!complete) {
        [[pipe fileHandleForReading] setReadabilityHandler:nil];
        [[errPipe fileHandleForReading] setReadabilityHandler:nil];
        [task terminate];
        /* terminate is SIGTERM; a helper that handles or ignores it would
         * otherwise hang waitUntilExit past every bound. */
        NSDate *grace = [NSDate dateWithTimeIntervalSinceNow:2.0];
        while ([task isRunning] && [grace timeIntervalSinceNow] > 0) usleep(50000);
        if ([task isRunning]) kill([task processIdentifier], SIGKILL);
    }
    /* The readability handlers are gone in both paths -- they removed themselves at
     * EOF, or the block above removed them -- so nothing signals after this. */
    dispatch_release(eof);
    @try { [task waitUntilExit]; } @catch (NSException *e) {}
    /* stderr's EOF can land a moment after the exit; give it that moment. */
    dispatch_semaphore_wait(errEof, dispatch_time(DISPATCH_TIME_NOW, 200LL*NSEC_PER_MSEC));
    dispatch_release(errEof);
    if (!complete) {
        aq_log_helper_stderr(errNote);
        *error = stopped ? aq_error(NSUserCancelledError, @"Sign-in cancelled.")
                         : aq_error(11, @"The anisette helper timed out."); return nil;
    }
    int status = [task terminationStatus];
    if (status != 0 || overflow || [out length] == 0) {
        aq_log_helper_stderr(errNote);
        if (status) *error = aq_error(11, [NSString stringWithFormat:@"The anisette helper exited with status %d.", status]);
        else if (overflow) *error = aq_error(11, @"The anisette helper returned more than 64 KiB.");
        else *error = aq_error(11, @"The anisette helper did not return usable data.");
        return nil;
    }
    NSDictionary *headers = aq_json_anisette(out, error);
    if (!headers) aq_log_helper_stderr(errNote);
    return headers;
}

/* The V3 provider holds the machine identity on THIS machine: a 16-byte
 * identifier and the adi.pb provisioning record (minted once through the
 * server's /v3/provisioning_session relay). Per fetch, the server derives the
 * one-time password and machine data from that pair; the local-user hash and
 * device UUID are computed here and never leave the machine. The identity file
 * sits beside the URL config and carries the client info the identity was
 * provisioned under -- presenting any other client info with these values
 * would break the pairing. The provisioning flavor matters: akd-context
 * identities pass Apple's edge, Xcode-context identities are refused (verified
 * 2026-09-14); hardware headers are optional either way. */
static NSDictionary *aq_v3_anisette(AQGSAProtocol *owner, NSString *endpoint, NSError **error) {
    NSString *identityPath = [[NSString stringWithUTF8String:tf_dir()] stringByAppendingPathComponent:@"gsa-anisette-v3.json"];
    NSDictionary *identity = aq_dict([NSJSONSerialization JSONObjectWithData:
        [NSData dataWithContentsOfFile:identityPath] options:0 error:NULL]);
    /* EVP decode rather than -initWithBase64Encoding: for one code path on
     * every target, the way aq_credentials already decodes. */
    NSData *identifier = nil;
    NSString *idb64 = aq_string([identity objectForKey:@"adi_identifier"]);
    if (idb64 && [idb64 length] >= 24 && !([idb64 length] % 4)) {
        const unsigned char *in = (const unsigned char *)[idb64 UTF8String];
        NSMutableData *dec = [NSMutableData dataWithLength:[idb64 length]];
        int len = EVP_DecodeBlock([dec mutableBytes], in, (int)[idb64 length]);
        if (len >= 16) {
            int pad = ([idb64 characterAtIndex:[idb64 length]-1] == '=') + ([idb64 characterAtIndex:[idb64 length]-2] == '=');
            [dec setLength:len - pad];
            identifier = dec;
        }
    }
    NSString *adi = aq_string([identity objectForKey:@"adi_pb"]);
    if ([identifier length] != 16 || !adi) {
        *error = aq_error(14, @"The V3 identity file needs a 16-byte adi_identifier and an adi_pb (both base64)."); return nil;
    }
    /* The derivation request carries the reusable identity, so the endpoint is
     * held to the same transport rule as every other provider: HTTPS, or plain
     * HTTP exactly on loopback. */
    NSURL *url = [NSURL URLWithString:endpoint];
    BOOL loopback = [[url host] isEqual:@"127.0.0.1"] || [[url host] isEqual:@"localhost"] ||
        [[url host] isEqual:@"::1"] || [[url host] isEqual:@"[::1]"];
    if ((![[url scheme] isEqual:@"https"] && !(loopback && [[url scheme] isEqual:@"http"])) ||
        ![url host] || [url user] || [url password] || [url fragment]) {
        *error = aq_error(10, @"The V3 anisette server must use HTTPS (HTTP is allowed only on loopback)."); return nil;
    }
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    [req setHTTPMethod:@"POST"];
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    [req setHTTPBody:[NSJSONSerialization dataWithJSONObject:
        [NSDictionary dictionaryWithObjectsAndKeys:aq_base64(identifier), @"identifier", adi, @"adi_pb", nil]
        options:0 error:NULL]];
    NSHTTPURLResponse *response = nil;
    NSData *data = aq_send(owner, req, &response, error);
    if (!data) return nil;
    /* The same whitelist, size and control-character checks every provider
     * response passes, applied to the derivation reply. */
    NSDictionary *json = aq_json_anisette(data, error);
    NSString *otp = aq_string([json objectForKey:@"X-Apple-I-MD"]), *mid = aq_string([json objectForKey:@"X-Apple-I-MD-M"]);
    NSString *rinfo = aq_string([json objectForKey:@"X-Apple-I-MD-RINFO"]);
    if ([response statusCode] != 200 || !otp || !mid) {
        syslog(LOG_NOTICE, "AquaTransport iCloud V3 anisette failed (HTTP %ld)", (long)[response statusCode]);
        *error = aq_error(11, @"The V3 anisette server did not return device data."); return nil;
    }
    /* LU is the raw SHA-256 of the identifier -- the same derivation the
     * provisioning tool and the C side use; RINFO comes from the derivation,
     * the client info from the provisioning record. */
    unsigned char lu[32];
    unsigned int lulen = 0;
    if (!EVP_Digest([identifier bytes], [identifier length], lu, &lulen, EVP_sha256(), NULL) || lulen != 32) {
        *error = aq_error(12, @"Could not derive the local user hash."); return nil;
    }
    NSMutableString *luHex = [NSMutableString string];
    for (int i = 0; i < 32; i++) [luHex appendFormat:@"%02x", lu[i]];
    const unsigned char *b = [identifier bytes];
    NSString *device = [NSString stringWithFormat:@"%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
        b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]];
    return [NSDictionary dictionaryWithObjectsAndKeys:
        otp, @"X-Apple-I-MD",
        mid, @"X-Apple-I-MD-M",
        luHex, @"X-Apple-I-MD-LU",
        rinfo ?: @"17106176", @"X-Apple-I-MD-RINFO",
        device, @"X-Mme-Device-Id",
        aq_string([identity objectForKey:@"client-info"]) ?: @"", @"X-MMe-Client-Info", nil];
}

/* One field of the local generator's reply: a non-empty string with no control characters,
 * no longer than a provider's fields are allowed to be. */
static NSString *aq_device_field(id value) {
    NSString *s = aq_string(value);
    return s && [s length] <= 16384 &&
        [s rangeOfCharacterFromSet:[NSCharacterSet controlCharacterSet]].location == NSNotFound ? s : nil;
}

/* An account's numeric identifier (DsPrsId) as Apple sends it, as a number or a string:
 * digits only, and short. Upstream's, ported 2026-12-26 for the Safari setup helper, which
 * checks the signed-in account against the one the Mac's own account store names; this
 * adapter's own exchange does not call it. */
__attribute__((unused))
static NSString *aq_account_identifier(id value) {
    NSString *identifier = [value isKindOfClass:[NSNumber class]] ? [value stringValue] : aq_string(value);
    return [identifier length] <= 32 &&
        [identifier rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789"] invertedSet]].location == NSNotFound ? identifier : nil;
}

/* The local generator's client side: a Unix socket to the root broker that runs Apple's own
 * AOSKit/CoreADI as the requesting user, so that a sandboxed client needs no access to
 * Apple's on-disk provisioning. It defines aq_adi_routing and the AQNativeAnisette class
 * and takes nothing from this file but aq_error, aq_string, aq_plist and the owner's
 * -isStopped. The broker, the worker and the provisioning exchange live in
 * aquatransport_anisette_service.m, built as the aquatransport-anisette executable. */
#include "aquatransport_anisette_client.inc"
/* How the generator, and so this Mac, describes itself to Apple. */
#include "aquatransport_client_info.inc"

/* The mark the local generator's header set carries. Not a header: nothing that applies the
 * set to a request, or copies it into GrandSlam's client data, lets it through. */
#define AQGenerated @"AQ-Generated"
/* What reaches Apple from a provider's header set: everything but the mark, and -- in the
 * client data, which never carried one -- the user agent. */
static BOOL aq_copied(NSString *key, BOOL clientData) {
    if ([key hasPrefix:@"AQ-"]) return NO;
    return !(clientData && [key isEqualToString:@"User-Agent"]);
}
/* The client identity the verification step presents for a header set. Another source's is
 * whatever that source's request carries. The local generator's is an Xcode request, as
 * ever, but with the machine the real one -- the identity the one-time password was issued to
 * -- and Xcode's application token where the generator's request had akd's. */
static NSString *aq_verification_identity(NSDictionary *headers) {
    NSString *client = [headers objectForKey:@"X-MMe-Client-Info"];
    if (![headers objectForKey:AQGenerated]) return client;
    NSRange application = [client rangeOfString:@" <" options:NSBackwardsSearch];
    if (!client || application.location == NSNotFound) return AQClient;
    return [[client substringToIndex:application.location] stringByAppendingString:
        @" <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>"];
}

/* The generator's reply under the names GrandSlam's request carries. The generator owns
 * provisioning and identity alike, so a reply missing either is an error rather than
 * something to complete from elsewhere. Account names, passwords, codes and tokens never
 * cross that socket: it is asked for device authentication and for nothing else. */
static NSDictionary *aq_local_anisette(AQGSAProtocol *owner, NSError **error) {
    if ([owner isStopped]) { *error = aq_error(NSUserCancelledError, @"Sign-in cancelled."); return nil; }
    NSDictionary *reply = nil;
    @try { reply = aq_dict([AQNativeAnisette headersForOwner:owner error:error]); }
    @catch (NSException *exception) { *error = aq_error(11, @"Local Anisette failed inside AOSKit."); return nil; }
    NSString *device = aq_device_field([reply objectForKey:@"device"]);
    NSString *machine = aq_device_field([reply objectForKey:@"X-Apple-MD-M"]);
    NSString *oneTime = aq_device_field([reply objectForKey:@"X-Apple-MD"]);
    NSString *routing = aq_adi_routing([reply objectForKey:@"X-Apple-I-MD-RINFO"]);
    if (!machine || !oneTime || !routing) {
        if (!*error) *error = aq_error(12, @"Local Anisette returned no usable device authentication data.");
        return nil;
    }
    /* A helper built before it returned its identity is refused rather than guessed from
     * this process: the provisioning that made the headers belongs to the hardware UUID
     * the helper reports. */
    if (!device) { *error = aq_error(13, @"Local Anisette returned no device identity. Update the helper and restart."); return nil; }
    /* The one-time password is issued to the machine the generator described to Apple when it
     * provisioned it: real model, installed system, akd's application token and user agent. A
     * request carrying it has to say the same thing. Both travel in the set like a remote
     * provider's client identity, which the request builders prefer to their own -- under the
     * key every one of them reads, X-MMe-Client-Info. Stored under any other spelling, the
     * GrandSlam envelope, the DAV headers and the Mail adapter keep the default identity, and
     * on 2026-11-26 Apple's edge answered the mismatch with a bare HTTP 503, no GrandSlam
     * status at all. */
    NSString *clientInfo = aq_client_info(), *userAgent = aq_akd_user_agent();
    if (!clientInfo || !userAgent) {
        *error = aq_error(13, @"Local Anisette is unavailable: this Mac has no usable model or system version.");
        return nil;
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:
        machine, @"X-Apple-I-MD-M", oneTime, @"X-Apple-I-MD", routing, @"X-Apple-I-MD-RINFO",
        device, @"X-Mme-Device-Id", aq_base64([device dataUsingEncoding:NSUTF8StringEncoding]), @"X-Apple-I-MD-LU",
        clientInfo, @"X-MMe-Client-Info", userAgent, @"User-Agent", @"local", AQGenerated, nil];
}

static NSDictionary *aq_anisette(AQGSAProtocol *owner, NSError **error) {
    NSMutableDictionary *headers = [NSMutableDictionary dictionary];
    NSString *path = [[NSString stringWithUTF8String:tf_dir()] stringByAppendingPathComponent:@"gsa-anisette-url.txt"];
    NSString *endpoint = [[NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:NULL]
                            stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if ([endpoint length]) {
        if ([endpoint hasPrefix:@"exec:"]) {
            NSDictionary *local = aq_exec_anisette(owner, [endpoint substringFromIndex:5], error);
            if (!local) return nil;
            [headers addEntriesFromDictionary:local];
        } else if ([endpoint hasPrefix:@"v3:"]) {
            NSDictionary *v3 = aq_v3_anisette(owner, [endpoint substringFromIndex:3], error);
            if (!v3) return nil;
            [headers addEntriesFromDictionary:v3];
        } else if ([endpoint hasPrefix:@"local:"]) {
            /* This Mac's own generator, over its local socket: no server anywhere, and
             * nothing after the keyword to configure. */
            NSDictionary *local = aq_local_anisette(owner, error);
            if (!local) return nil;
            [headers addEntriesFromDictionary:local];
        } else {
        NSURL *url = [NSURL URLWithString:endpoint];
        /* NSURL renders an IPv6 loopback authority differently across releases:
         * the systems this adapter targets expose the host as "::1" without the
         * brackets, newer Foundation builds have been known to keep them. Accept
         * both spellings so a loopback provider is not mistaken for a remote
         * HTTP host, which HTTP on loopback explicitly permits. */
        BOOL local = [[url host] isEqual:@"127.0.0.1"] || [[url host] isEqual:@"localhost"] ||
            [[url host] isEqual:@"::1"] || [[url host] isEqual:@"[::1]"];
        if ((![[url scheme] isEqual:@"https"] && !(local && [[url scheme] isEqual:@"http"])) ||
            ![url host] || [url user] || [url password] || [url fragment]) {
            *error = aq_error(10, @"The anisette server must use HTTPS (HTTP is allowed only on loopback)."); return nil;
        }
        NSDictionary *remote = aq_remote_anisette(owner, [NSMutableURLRequest requestWithURL:url], error);
        if (!remote) return nil;
        [headers addEntriesFromDictionary:remote];
        }
    } else {
        /* Nothing configured. AOSKit's own Objective-C wrapper is asked first -- it costs
         * no request and needs no helper -- and whatever it does not supply comes from this
         * Mac's generator. Nothing else is tried: an administrator who wants a server names
         * one above. The shared public provider that used to stand in here sent the hardware
         * UUID, with the machine's address attached, to a third party; it has not answered
         * since 2026-09 and it is gone. */
        dlopen("/System/Library/PrivateFrameworks/AOSKit.framework/AOSKit", RTLD_LAZY | RTLD_LOCAL);
        Class utility = NSClassFromString(@"AOSUtilities");
        SEL otp = NSSelectorFromString(@"retrieveOTPHeadersForDSID:");
        SEL udid = NSSelectorFromString(@"machineUDID");
        if ([utility respondsToSelector:otp] && [utility respondsToSelector:udid]) {
            NSDictionary *d = aq_dict(((id(*)(id,SEL,id))objc_msgSend)(utility, otp, @"-2"));
            NSString *machine = aq_string([d objectForKey:@"X-Apple-MD-M"]);
            NSString *oneTime = aq_string([d objectForKey:@"X-Apple-MD"]);
            NSString *device = aq_string(((id(*)(id,SEL))objc_msgSend)(utility, udid));
            if (machine && oneTime && device) {
                [headers setObject:machine forKey:@"X-Apple-I-MD-M"];
                [headers setObject:oneTime forKey:@"X-Apple-I-MD"];
                [headers setObject:device forKey:@"X-Mme-Device-Id"];
                [headers setObject:aq_base64([device dataUsingEncoding:NSUTF8StringEncoding]) forKey:@"X-Apple-I-MD-LU"];
                [headers setObject:@"84215040" forKey:@"X-Apple-I-MD-RINFO"];
            }
        }
        if (![headers count]) {
            NSDictionary *local = aq_local_anisette(owner, error);
            if (!local) return nil;
            [headers addEntriesFromDictionary:local];
        }
    }
    for (NSString *key in [NSArray arrayWithObjects:@"X-Apple-I-MD", @"X-Apple-I-MD-M", @"X-Apple-I-MD-LU", @"X-Apple-I-MD-RINFO", @"X-Mme-Device-Id", nil]) {
        if (!aq_string([headers objectForKey:key])) {
            *error = aq_error(12, @"The anisette provider did not return the required device authentication data."); return nil;
        }
    }
    NSDateFormatter *date = [[[NSDateFormatter alloc] init] autorelease];
    [date setLocale:[[[NSLocale alloc] initWithLocaleIdentifier:@"en_US_POSIX"] autorelease]];
    [date setTimeZone:[NSTimeZone timeZoneForSecondsFromGMT:0]];
    [date setDateFormat:@"yyyy-MM-dd'T'HH:mm:ss'Z'"];
    [headers setObject:[date stringFromDate:[NSDate date]] forKey:@"X-Apple-I-Client-Time"];
    [headers setObject:[[NSTimeZone localTimeZone] name] forKey:@"X-Apple-I-TimeZone"];
    [headers setObject:[[NSLocale currentLocale] localeIdentifier] forKey:@"X-Apple-Locale"];
    return headers;
}

static NSMutableURLRequest *aq_apple_request(NSString *url, NSDictionary *headers) {
    NSMutableURLRequest *r = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
    [r setValue:@"text/x-xml-plist" forHTTPHeaderField:@"Content-Type"];
    [r setValue:@"text/x-xml-plist" forHTTPHeaderField:@"Accept"];
    /* The defaults describe this machine, the way upstream's adapter's do, and a provider's
     * set replaces them wherever it names the identity: a request whose envelope says one
     * device while its one-time password was minted for another is dropped at Apple's edge
     * with a bare 503 (*When sign-in fails at its first step*). Until 2026-12-26 the defaults
     * were a fixed MacBookPro13,2 under Xcode with a Mojave-era akd, which stood whenever a
     * set carried no identity of its own; they remain only as the fallback for a host the
     * helpers cannot describe (PR #5 review). */
    [r setValue:aq_akd_user_agent() ?: @"akd/1.0 CFNetwork/978.0.7 Darwin/18.7.0" forHTTPHeaderField:@"User-Agent"];
    [r setValue:aq_client_info() ?: AQClient forHTTPHeaderField:@"X-Mme-Client-Info"];
    for (NSString *k in headers) if (aq_copied(k, NO)) [r setValue:[headers objectForKey:k] forHTTPHeaderField:k];
    return r;
}
/* What a GrandSlam request carries beside its body. GSAPort sends the one-time password
 * inside cpd, so the envelope holds the machine and device identity and not the password a
 * second time. It also carries the client identity, and the user agent where the set names
 * one: a request that describes one device on the outside and presents another's one-time
 * password inside is dropped at Apple's edge with a bare 503 (10.9.5, 2026-11-26). Every
 * provider stores the client identity under the same key, the one read here. */
/* The status of the exchange's last refusal, for a caller that has to tell a wrong password
 * from a challenge. Sign-in runs on one serial queue, so one pair serves. */
static long aq_refusal_hsc, aq_refusal_ec;
static NSDictionary *aq_grandslam_envelope(NSDictionary *headers) {
    NSMutableDictionary *envelope = [NSMutableDictionary dictionary];
    for (NSString *k in [NSArray arrayWithObjects:@"X-Apple-I-MD-M", @"X-Mme-Device-Id", @"X-MMe-Client-Info", @"User-Agent", nil])
        if ([headers objectForKey:k]) [envelope setObject:[headers objectForKey:k] forKey:k];
    return envelope;
}
static NSDictionary *aq_exchange(AQGSAProtocol *owner, NSMutableDictionary *payload, NSDictionary *headers, NSError **error) {
    NSMutableDictionary *cpd = [NSMutableDictionary dictionary];
    for (NSString *k in headers) if (aq_copied(k, YES)) [cpd setObject:[headers objectForKey:k] forKey:k];
    [cpd setObject:[NSNumber numberWithBool:YES] forKey:@"bootstrap"];
    [cpd setObject:[NSNumber numberWithBool:YES] forKey:@"icscrec"];
    [cpd setObject:[NSNumber numberWithBool:NO] forKey:@"pbe"];
    [cpd setObject:[NSNumber numberWithBool:YES] forKey:@"prkgen"];
    /* svct is the service category; com.apple.gs.xcode.auth belongs to
     * X-Apple-App-Info during verification, not this field. */
    [cpd setObject:@"iCloud" forKey:@"svct"];
    [cpd setObject:@"en_US" forKey:@"loc"];
    [payload setObject:cpd forKey:@"cpd"];
    NSDictionary *outer = [NSDictionary dictionaryWithObjectsAndKeys:
        [NSDictionary dictionaryWithObject:@"1.0.1" forKey:@"Version"], @"Header", payload, @"Request", nil];
    NSMutableURLRequest *req = aq_apple_request(@"https://gsa.apple.com/grandslam/GsService2", aq_grandslam_envelope(headers));
    [req setValue:@"*/*" forHTTPHeaderField:@"Accept"];
    [req setHTTPMethod:@"POST"]; [req setHTTPBody:aq_encode(outer)];
    NSHTTPURLResponse *r = nil;
    NSData *data = aq_send(owner, req, &r, error);
    if (!data) return nil;
    NSDictionary *result = aq_dict([aq_plist(data) objectForKey:@"Response"]);
    NSDictionary *status = aq_dict([result objectForKey:@"Status"]);
    id ec = [status objectForKey:@"ec"];
    if ([r statusCode] != 200 || !result || !status || ![ec isKindOfClass:[NSNumber class]] || [ec integerValue] != 0) {
        id hsc = [status objectForKey:@"hsc"];
        aq_refusal_hsc = [hsc isKindOfClass:[NSNumber class]] ? [hsc integerValue] : -1L;
        aq_refusal_ec = [ec isKindOfClass:[NSNumber class]] ? [ec integerValue] : -1L;
        syslog(LOG_NOTICE, "AquaTransport GrandSlam %s failed (HTTP %ld, hsc %ld, ec %ld)",
            [[payload objectForKey:@"o"] isEqual:@"init"] ? "init" : "complete", (long)[r statusCode],
            (long)aq_refusal_hsc, (long)aq_refusal_ec);
#ifdef AQ_GSA_EXCHANGE_FAILURE
        /* Optional diagnostic for the standalone Safari helper. Not compiled into the system
         * sign-in adapter; it cannot change the exchange. */
        AQ_GSA_EXCHANGE_FAILURE(r, status);
#endif
        *error = aq_error(20, @"Apple rejected the GrandSlam exchange."); return nil;
    }
    return result;
}
static NSDictionary *aq_decrypt(NSData *encrypted, unsigned char key[32]) {
    if (![encrypted length] || [encrypted length] > 1024*1024 || [encrypted length]%16) return nil;
    unsigned char aes[32], iv[32]; unsigned int len;
    if (!HMAC(EVP_sha256(), key, 32, (unsigned char *)"extra data key:", strlen("extra data key:"), aes, &len) ||
        !HMAC(EVP_sha256(), key, 32, (unsigned char *)"extra data iv:", strlen("extra data iv:"), iv, &len)) {
        OPENSSL_cleanse(aes, sizeof aes); OPENSSL_cleanse(iv, sizeof iv); return nil;
    }
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    NSMutableData *plain = [NSMutableData dataWithLength:[encrypted length]+16];
    int a = 0, b = 0;
    int ok = ctx && EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, aes, iv) &&
        EVP_DecryptUpdate(ctx, [plain mutableBytes], &a, [encrypted bytes], (int)[encrypted length]) &&
        EVP_DecryptFinal_ex(ctx, (unsigned char *)[plain mutableBytes]+a, &b);
    EVP_CIPHER_CTX_free(ctx); OPENSSL_cleanse(aes, sizeof aes); OPENSSL_cleanse(iv, sizeof iv);
    NSDictionary *result = nil;
    if (ok) {
        [plain setLength:a+b]; result = aq_plist(plain);
        if (!result) {
            NSMutableData *wrapped = [NSMutableData dataWithData:[@"<plist version=\"1.0\">" dataUsingEncoding:NSUTF8StringEncoding]];
            [wrapped appendData:plain]; [wrapped appendData:[@"</plist>" dataUsingEncoding:NSUTF8StringEncoding]];
            result = aq_plist(wrapped);
            OPENSSL_cleanse([wrapped mutableBytes], [wrapped length]);
        }
    }
    OPENSSL_cleanse([plain mutableBytes], [plain length]);
    return result;
}

/* A base64 value as bytes: empty, misaligned or oversized input, and anything that is not
 * base64 at all, give nil. */
static NSData *aq_unbase64(id value) {
    NSData *ascii = [aq_string(value) dataUsingEncoding:NSASCIIStringEncoding];
    NSUInteger n = [ascii length];
    if (!n || n > 1024*1024 || n % 4) return nil;
    const unsigned char *in = [ascii bytes];
    NSMutableData *out = [NSMutableData dataWithLength:n];
    int len = EVP_DecodeBlock([out mutableBytes], in, (int)n);
    if (len <= 0) return nil;
    if (in[n-1] == '=') len--;
    if (n > 1 && in[n-2] == '=') len--;
    [out setLength:len];
    return len ? out : nil;
}
/* A response header by name, whatever case the server spelled it in. */
static NSString *aq_response_header(NSHTTPURLResponse *response, NSString *wanted) {
    for (id key in [response allHeaderFields])
        if ([key isKindOfClass:[NSString class]] && [[(NSString *)key lowercaseString] isEqual:[wanted lowercaseString]])
            return aq_string([[response allHeaderFields] objectForKey:key]);
    return nil;
}
/* The token Apple returns with an accepted code: base64 of the service's name, a colon, and
 * the token. Anything else is not one. */
static NSString *aq_pet_from_header(id value) {
    NSData *decoded = aq_unbase64(value);
    NSString *envelope = decoded ? [[[NSString alloc] initWithData:decoded encoding:NSUTF8StringEncoding] autorelease] : nil;
    NSString *prefix = @"com.apple.gs.idms.pet:";
    if (![envelope hasPrefix:prefix]) return nil;
    return aq_device_field([envelope substringFromIndex:[prefix length]]);
}

/* What a reply holds, by key names only: a value may name the account. */
static NSString *aq_shape(NSData *d) {
    id parsed = aq_plist(d) ?: aq_dict([NSJSONSerialization JSONObjectWithData:d options:0 error:NULL]);
    if ([parsed isKindOfClass:[NSArray class]]) return [NSString stringWithFormat:@"a list of %lu items", (unsigned long)[(NSArray *)parsed count]];
    if (![parsed isKindOfClass:[NSDictionary class]]) return @"neither a property list nor JSON";
    NSMutableArray *names = [NSMutableArray array];
    for (id key in (NSDictionary *)parsed) if ([key isKindOfClass:[NSString class]]) [names addObject:key];
    return [NSString stringWithFormat:@"keys: %@", [names count] ? [[names sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@", "] : @"none"];
}

/* The two requests of the second factor: the prompt on the trusted devices, and the code's
 * validation. Where `pet` is given, an accepted code's password-equivalent token is put
 * there -- nil if Apple's reply carries none. */
static BOOL aq_second_factor(AQGSAProtocol *owner, NSString *identity, NSString *code, NSString **pet, NSError **error) {
    if (pet) *pet = nil;
    NSDictionary *headers = aq_anisette(owner, error);
    if (!headers) return NO;
    NSMutableURLRequest *req;
    if (!code) {
        /* The prompt, as AltSign asks for it: Xcode's own profile, the device described as
         * the one-time password's issuer describes it. With this adapter's usual profile
         * Apple answered this request with HTTP 403 (10.9.5, 2026-11-26), and no code was
         * pushed; a code read off a trusted device by hand still completes the sign-in. */
        req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"https://gsa.apple.com/auth/verify/trusteddevice"]];
        [req setValue:@"text/x-xml-plist" forHTTPHeaderField:@"Content-Type"];
        [req setValue:@"text/x-xml-plist" forHTTPHeaderField:@"Accept"];
        [req setValue:@"Xcode" forHTTPHeaderField:@"User-Agent"];
        [req setValue:@"en-us" forHTTPHeaderField:@"Accept-Language"];
        for (NSString *k in [NSArray arrayWithObjects:@"X-Apple-I-MD", @"X-Apple-I-MD-M", @"X-Apple-I-MD-LU",
                                 @"X-Apple-I-MD-RINFO", @"X-Mme-Device-Id", @"X-MMe-Client-Info", @"X-Apple-I-Client-Time",
                                 @"X-Apple-Locale", @"X-Apple-I-TimeZone", nil])
            if ([headers objectForKey:k]) [req setValue:[headers objectForKey:k] forHTTPHeaderField:k];
    } else {
        req = aq_apple_request(@"https://gsa.apple.com/grandslam/GsService2/validate", headers);
        /* Only for the local generator: another source's verification request carries what it
         * always carried. */
        if ([headers objectForKey:AQGenerated]) [req setValue:aq_verification_identity(headers) forHTTPHeaderField:@"X-Mme-Client-Info"];
    }
    [req setValue:identity forHTTPHeaderField:@"X-Apple-Identity-Token"];
    [req setValue:@"com.apple.gs.xcode.auth" forHTTPHeaderField:@"X-Apple-App-Info"];
    [req setValue:@"11.2 (11B41)" forHTTPHeaderField:@"X-Xcode-Version"];
    if (code) [req setValue:code forHTTPHeaderField:@"security-code"];
    NSHTTPURLResponse *r = nil;
    NSData *d = aq_send(owner, req, &r, error);
    if (!d) return NO;
    NSDictionary *body = aq_plist(d);
    /* The notification is answered in the SRP envelope; /validate carries its ec at the top
     * level. Read whichever one this reply has. */
    NSDictionary *status = [body objectForKey:@"ec"] ? body : aq_dict([body objectForKey:@"Status"]);
    id ec = [status objectForKey:@"ec"];
    BOOL numeric = [ec isKindOfClass:[NSNumber class]];
    syslog(LOG_NOTICE, "AquaTransport verification %s response (HTTP %ld, ec %ld, recognized=%d)",
        code ? "validation" : "notification", (long)[r statusCode], numeric ? (long)[ec integerValue] : -1L, numeric);
    /* For a code, a numeric ec of zero is what acceptance looks like: no other reply will do.
     * The old check read ec from Status alone, so a validation that Apple refused with a
     * top-level ec passed as approved, and the retry went on to a second password exchange
     * on a code that had never been accepted. */
    if ([r statusCode] != 200 || (code && !numeric) || (ec && (!numeric || [ec integerValue] != 0))) {
        /* What a refused prompt was answered with, by key names only. */
        if (!code) {
            NSString *type = aq_response_header(r, @"Content-Type") ?: @"no content type";
            syslog(LOG_NOTICE, "AquaTransport verification prompt reply (HTTP %ld, %s, %lu bytes, %s)", (long)[r statusCode],
                [type UTF8String], (unsigned long)[d length], [aq_shape(d) UTF8String]);
        }
        syslog(LOG_NOTICE, "AquaTransport iCloud %s rejected (HTTP %ld, code 21)",
            code ? "verification code" : "verification prompt", (long)[r statusCode]);
        *error = aq_error(21, @"Apple rejected the verification request."); return NO;
    }
    if (code && pet) {
        *pet = aq_pet_from_header(aq_response_header(r, @"X-Apple-PE-Token"));
        syslog(LOG_NOTICE, "AquaTransport verification token %s", *pet ? "issued" : "absent");
    }
    return YES;
}

/* Whether a password field could be a password with the code on the end: more than six
 * characters, the last six of them digits. */
static BOOL aq_code_on_end(NSString *password) {
    if ([password length] <= 6) return NO;
    NSRange tail = NSMakeRange([password length]-6, 6);
    NSCharacterSet *other = [[NSCharacterSet characterSetWithCharactersInString:@"0123456789"] invertedSet];
    return [password rangeOfCharacterFromSet:other options:0 range:tail].location == NSNotFound;
}
static NSDictionary *aq_password_login(AQGSAProtocol *owner, NSString *user, NSString *account, NSString *password, NSError **error);

static NSDictionary *aq_login(AQGSAProtocol *owner, NSString *user, NSString *password, NSError **error) {
    /* Runs on the serial worker queue. No passwords are retained between attempts. */
    for (NSString *k in [[[AQPending allKeys] copy] autorelease]) {
        if ([[[AQPending objectForKey:k] objectForKey:@"expires"] timeIntervalSinceNow] <= 0) [AQPending removeObjectForKey:k];
    }
    NSString *account = [user lowercaseString];
    NSDictionary *pending = [AQPending objectForKey:account];
    if (pending) {
        NSUInteger length = [password length];
        NSNumber *submitted = [pending objectForKey:@"passwordLength"];
        /* On the retry the code follows the password; where the pane asks for the code alone,
         * it is the password. */
        /* The password again, and nothing else: the code has not arrived, or was lost. Apple
         * is asked again, and sends the code again. Refusing it here, as was done until
         * 2026-11-26, kept the request from Apple, and no code came. Only the length is kept,
         * so a different string of that length goes too, and Apple refuses it as a password. */
        BOOL again = submitted && length == [submitted unsignedIntegerValue];
        if (again) {
            syslog(LOG_NOTICE, "AquaTransport iCloud password given again with a code awaited; asking Apple again");
            [AQPending removeObjectForKey:account];
            return aq_password_login(owner, user, account, password, error);
        }
        BOOL appended = submitted && length > 6 && length - 6 == [submitted unsignedIntegerValue];
        BOOL alone = submitted && length == 6 && [submitted unsignedIntegerValue] != 6;
        NSString *code = appended ? [password substringFromIndex:length-6] : alone ? password : nil;
        if (!code || [code rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789"] invertedSet]].location != NSNotFound) {
            *error = aq_error(401, @"Enter your password followed by the six-digit verification code."); return nil;
        }
        NSString *pet = nil;
        if (!aq_second_factor(owner, [pending objectForKey:@"identity"], code, &pet, error)) return nil;
        /* An accepted code is what Apple was waiting for. The token it returns with the code
         * completes the sign-in, and the exchange that asked is not run again: run again on
         * 2026-11-26, it was answered 409 a second time and the attempt went on to spend the
         * code twice. Only a reply that carries no token falls back to repeating it.
         * The pending entry owns the challenge's session, so the copy is taken before the
         * entry is let go of. */
        NSMutableDictionary *verified = pet ? [[aq_dict([pending objectForKey:@"session"]) mutableCopy] autorelease] : nil;
        [AQPending removeObjectForKey:account];
        if (verified) {
            [verified setObject:[NSDictionary dictionaryWithObject:
                [NSDictionary dictionaryWithObject:pet forKey:@"token"] forKey:@"com.apple.gs.idms.pet"] forKey:@"t"];
            syslog(LOG_NOTICE, "AquaTransport iCloud verification accepted; signing in with Apple's password-equivalent token (adapter 5)");
            return verified;
        }
        syslog(LOG_NOTICE, "AquaTransport iCloud verification accepted without a password-equivalent token; repeating the exchange (adapter 5)");
        if (alone) { *error = aq_error(41, @"Enter your password followed by the six-digit verification code."); return nil; }
        password = [password substringToIndex:length-6];
    }
    /* No challenge is pending here and the password ends in six digits. On this pane a
     * two-factor account is signed in with the password and the code together, to whichever
     * process sends the request, and that process need not be the one that asked for the
     * code: on 2026-11-26 iMessage's agent held the challenge and spent the code while the
     * pane's helper, sent the same string, gave Apple the whole of it as the password and
     * was refused (-22406). So ask with the six digits off. A challenge that comes back is
     * what they are then checked against, as on any retry. Only when the shorter string is
     * refused as the password were they part of it, and the field goes as it was typed. */
    if (aq_code_on_end(password)) {
        aq_refusal_hsc = aq_refusal_ec = 0;
        NSError *shorter = nil;
        NSDictionary *session = aq_password_login(owner, user, account, [password substringToIndex:[password length]-6], &shorter);
        if (session) return session;
        if ([shorter code] == 401 && [AQPending objectForKey:account]) {
            syslog(LOG_NOTICE, "AquaTransport iCloud password and code given together; checking the code against the challenge (adapter 5)");
            return aq_login(owner, user, password, error);
        }
        if (aq_refusal_hsc == 401 && aq_refusal_ec == -22406 && [shorter code] == 20) {
            syslog(LOG_NOTICE, "AquaTransport iCloud password ends in six digits; signing in with it as typed (adapter 5)");
        } else { *error = shorter; return nil; }
    }
    return aq_password_login(owner, user, account, password, error);
}

/* One password exchange. The session once Apple accepts it; on a challenge, nil with error
 * 401, the challenge left pending for the account so that the old client asks for the code. */
static NSDictionary *aq_password_login(AQGSAProtocol *owner, NSString *user, NSString *account, NSString *password, NSError **error) {
    NSDictionary *headers = aq_anisette(owner, error);
    if (!headers) return nil;
    unsigned char A[256], M[32], key[32] = {0};
    aq_srp *srp = aq_srp_new(A);
    if (!srp) { *error = aq_error(22, @"Could not initialize SRP."); return nil; }
    NSDictionary *spd = nil;
    @try {
        NSMutableDictionary *init = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            [NSData dataWithBytes:A length:sizeof A], @"A2k", [NSArray arrayWithObjects:@"s2k", @"s2k_fo", nil], @"ps", user, @"u", @"init", @"o", nil];
        NSDictionary *challenge = aq_exchange(owner, init, headers, error);
        if (!challenge) return nil;
        NSData *salt = aq_data([challenge objectForKey:@"s"]), *B = aq_data([challenge objectForKey:@"B"]);
        NSString *protocol = aq_string([challenge objectForKey:@"sp"]), *continuation = aq_string([challenge objectForKey:@"c"]);
        id iterations = [challenge objectForKey:@"i"];
        NSData *pw = [password dataUsingEncoding:NSUTF8StringEncoding];
        if (![iterations isKindOfClass:[NSNumber class]] || [iterations longLongValue] < 1 || [iterations longLongValue] > 1000000 ||
            !continuation || !aq_srp_challenge(srp, [user UTF8String], [pw bytes], [pw length], [protocol UTF8String],
                [salt bytes], [salt length], [iterations unsignedIntValue], [B bytes], [B length], M)) {
            *error = aq_error(23, @"Invalid GrandSlam SRP challenge."); return nil;
        }
        NSMutableDictionary *complete = [NSMutableDictionary dictionaryWithObjectsAndKeys:continuation, @"c",
            [NSData dataWithBytes:M length:sizeof M], @"M1", user, @"u", @"complete", @"o", nil];
        syslog(LOG_NOTICE, "AquaTransport GrandSlam challenge accepted (%s); sending iCloud proof (adapter 5)",
            [protocol isEqual:@"s2k_fo"] ? "s2k_fo" : "s2k");
        NSDictionary *reply = aq_exchange(owner, complete, headers, error);
        if (!reply) return nil;
        NSData *M2 = aq_data([reply objectForKey:@"M2"]);
        if (!aq_srp_verify(srp, [M2 bytes], [M2 length], key)) {
            syslog(LOG_NOTICE, "AquaTransport iCloud proof rejected (server proof invalid, code 24)");
            *error = aq_error(24, @"GrandSlam server proof did not verify."); return nil;
        }
        spd = aq_decrypt(aq_data([reply objectForKey:@"spd"]), key);
        if (!spd) {
            syslog(LOG_NOTICE, "AquaTransport iCloud proof rejected (session data invalid, code 25)");
            *error = aq_error(25, @"Invalid encrypted GrandSlam session data."); return nil;
        }
        NSDictionary *status = aq_dict([reply objectForKey:@"Status"]);
        /* The verification hint normally rides in Status. It has also been seen in the
         * encrypted session, so look there first and fall back. */
        NSString *secondary = aq_string([spd objectForKey:@"au"]);
        if (!secondary) secondary = aq_string([status objectForKey:@"au"]);
        NSInteger hsc = [[status objectForKey:@"hsc"] integerValue];
        /* hsc 409 is itself the authenticated indication that verification is wanted, and the
         * hint is only a hint: Apple has answered 409 with no au at all, and the method's
         * name is theirs to change. So a 409 goes to the trusted-device flow unless the hint
         * names a method this adapter knows it cannot do -- SMS, which needs a delivery
         * channel there is no adapter for. */
        if ((hsc == 409 || [secondary isEqual:@"trustedDeviceSecondaryAuth"]) && ![secondary isEqual:@"secondaryAuth"]) {
            NSString *dsid = aq_string([spd objectForKey:@"adsid"]), *token = aq_string([spd objectForKey:@"GsIdmsToken"]);
            if (!dsid || !token) {
                syslog(LOG_NOTICE, "AquaTransport iCloud verification requested without a session (code 26)");
                *error = aq_error(26, @"Missing verification session."); return nil;
            }
            NSString *identity = aq_base64([[NSString stringWithFormat:@"%@:%@", dsid, token] dataUsingEncoding:NSUTF8StringEncoding]);
            /* Where Apple names the trusted-device method, ask for the prompt, but do not make
             * it a condition: the code can be read off one of them by hand. Where it names
             * none, the code is already on its way -- Apple sent it with this answer. On
             * 2026-11-26 codes were accepted ten and twenty-two seconds after such answers
             * while a request for them was answered HTTP 403 every time, and SideStore's
             * SideSign came to the same conclusion on 2026-10-13 -- so none is made. */
            if (secondary) {
                NSError *notificationError = nil;
                if (!aq_second_factor(owner, identity, nil, NULL, &notificationError))
                    syslog(LOG_NOTICE, "AquaTransport iCloud verification prompt could not be requested (code %ld); a code read from another device still completes sign-in",
                           (long)[notificationError code]);
            } else syslog(LOG_NOTICE, "AquaTransport iCloud verification code not requested: Apple names no method, and sends it with this answer");
            if ([owner isStopped]) { *error = aq_error(NSUserCancelledError, @"Sign-in cancelled."); return nil; }
            if ([AQPending count] >= 32) [AQPending removeAllObjects];
            /* The challenge's own session is kept: with the code's token, it is the login. */
            [AQPending setObject:[NSDictionary dictionaryWithObjectsAndKeys:identity, @"identity",
                spd, @"session", [NSNumber numberWithUnsignedInteger:[password length]], @"passwordLength",
                [NSDate dateWithTimeIntervalSinceNow:300], @"expires", nil] forKey:account];
            syslog(LOG_NOTICE, "AquaTransport iCloud verification required (method %s, hsc %ld, hint %s, code 401)",
                [secondary isEqual:@"trustedDeviceSecondaryAuth"] ? "trusted-device" : secondary ? [secondary UTF8String] : "unlabelled",
                (long)hsc, aq_string([spd objectForKey:@"au"]) ? "session" : secondary ? "status" : "absent");
            *error = aq_error(401, @"Approve sign-in on your trusted device, then enter your password followed by the six-digit code."); return nil;
        }
        if (secondary || hsc != 200) {
            syslog(LOG_NOTICE, "AquaTransport iCloud proof rejected (verification %s, hsc %ld, code 27)",
                [secondary UTF8String] ?: "none", (long)hsc);
            *error = aq_error(27, @"This account requires an unsupported verification method (such as SMS)."); return nil;
        }
        syslog(LOG_NOTICE, "AquaTransport iCloud proof accepted (adapter 5)");
    } @finally { aq_srp_free(srp); OPENSSL_cleanse(key, sizeof key); OPENSSL_cleanse(M, sizeof M); }
    return spd;
}

static NSDictionary *aq_result(NSHTTPURLResponse *response, NSData *data) {
    return [NSDictionary dictionaryWithObjectsAndKeys:response, @"response", data, @"data", nil];
}
static NSDictionary *aq_bridge(AQGSAProtocol *owner, NSURLRequest *original, NSError **error) {
    NSDictionary *idsBody = aq_ids_url([original URL]) ? aq_request_plist(original) : nil;
    NSString *idsUser = aq_string([idsBody objectForKey:@"username"]);
    NSString *idsPassword = aq_string([idsBody objectForKey:@"password"]);
    NSArray *credentials = aq_ids_url([original URL]) ?
        (idsUser && idsPassword ? [NSArray arrayWithObjects:idsUser, idsPassword, nil] : nil) : aq_credentials(original);
    if (!credentials) { *error = aq_error(30, @"Unsupported iCloud credential format."); return nil; }
    if (aq_settings_request(original, credentials)) {
        NSDictionary *headers = aq_anisette(owner, error);
        if (!headers) return nil;
        NSMutableURLRequest *req = [[original mutableCopy] autorelease];
        for (NSString *k in headers) if (aq_copied(k, NO)) [req setValue:[headers objectForKey:k] forHTTPHeaderField:k];
        NSHTTPURLResponse *response = nil;
        NSData *data = aq_send(owner, req, &response, error);
        if (data) syslog(LOG_NOTICE, "AquaTransport iCloud account refresh completed (HTTP %ld, adapter 5)", (long)[response statusCode]);
        return data ? aq_result(response, data) : nil;
    }
    /* Account lookup ignores case, but M1 hashes the username bytes. Use the
     * same canonical spelling in init, the proof, complete and token exchange.
     * The password remains byte-for-byte as submitted. */
    NSString *submittedUser = [credentials objectAtIndex:0];
    NSString *user = [submittedUser lowercaseString];
    syslog(LOG_NOTICE, "AquaTransport iCloud credentials decoded (source %s, account case normalized %s, password field %lu characters)",
        [[[original valueForHTTPHeaderField:@"Authorization"] lowercaseString] hasPrefix:@"basic "] ? "Basic" : "plist",
        [submittedUser isEqual:user] ? "no" : "yes", (unsigned long)[[credentials objectAtIndex:1] length]);
    NSDictionary *session = aq_login(owner, user, [credentials objectAtIndex:1], error);
    if (!session) return nil;
    NSString *pet = aq_string([aq_dict([aq_dict([session objectForKey:@"t"]) objectForKey:@"com.apple.gs.idms.pet"]) objectForKey:@"token"]);
    if (!pet) { *error = aq_error(31, @"Apple did not issue an iCloud password-equivalent token."); return nil; }
    NSDictionary *headers = aq_anisette(owner, error);
    if (!headers) return nil;
    NSHTTPURLResponse *response = nil;
    if (aq_ids_url([original URL])) {
        /* A PET is not an IDS profile token. Exchange it for the legacy Madrid
         * delegate, then translate only the authenticated service credentials.
         * This avoids the rate-limited profile password endpoint altogether. */
        NSMutableURLRequest *req = aq_apple_request(@"https://setup.icloud.com/setup/iosbuddy/loginDelegates", headers);
        [req setHTTPMethod:@"POST"];
        [req setValue:aq_basic(user, pet) forHTTPHeaderField:@"Authorization"];
        NSString *adsid = aq_string([session objectForKey:@"adsid"]);
        if (adsid) [req setValue:adsid forHTTPHeaderField:@"X-Apple-ADSID"];
        NSDictionary *body = [NSDictionary dictionaryWithObjectsAndKeys:
            user, @"apple-id", pet, @"password", [headers objectForKey:@"X-Mme-Device-Id"], @"client-id",
            [NSDictionary dictionaryWithObject:[NSDictionary dictionary] forKey:@"com.apple.madrid"], @"delegates", nil];
        [req setHTTPBody:aq_encode(body)];
        NSData *data = aq_send(owner, req, &response, error);
        if (!data) return nil;
        NSDictionary *reply = aq_plist(data);
        NSDictionary *delegate = aq_dict([aq_dict([reply objectForKey:@"delegates"]) objectForKey:@"com.apple.madrid"]);
        id status = [reply objectForKey:@"status"], delegateStatus = [delegate objectForKey:@"status"];
        syslog(LOG_NOTICE, "AquaTransport iMessage delegate authentication completed (HTTP %ld, status %ld, delegate status %ld, adapter 10)",
            (long)[response statusCode], [status isKindOfClass:[NSNumber class]] ? (long)[status integerValue] : -1L,
            [delegateStatus isKindOfClass:[NSNumber class]] ? (long)[delegateStatus integerValue] : -1L);
        NSDictionary *service = aq_dict([delegate objectForKey:@"service-data"]);
        NSString *profile = aq_string([service objectForKey:@"profile-id"]), *token = aq_string([service objectForKey:@"auth-token"]);
        if ([response statusCode] != 200 || ![status isKindOfClass:[NSNumber class]] || [status integerValue] != 0 ||
            ![delegateStatus isKindOfClass:[NSNumber class]] || [delegateStatus integerValue] != 0 || !profile || !token) {
            *error = aq_error(45, @"Apple did not issue iMessage service credentials."); return nil;
        }
        NSDictionary *result = [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithInt:0], @"status",
            profile, @"profile-id", token, @"auth-token", nil];
        return aq_result(response, aq_encode(result));
    }
    if ([[[original URL] path] isEqual:@"/setup/iosbuddy/loginDelegates"]) {
        /* Classification accepts gzip-encoded plist credentials, so this body must
         * be reread through the same bounded decode; a raw plist parse would fail
         * here only after the password exchange had already run, stranding a
         * claimed request that could neither proceed nor fall back. Decoding is
         * preferred over refusing compressed bodies at classification: the other
         * login endpoints never reread the body, so a blanket refusal would
         * needlessly push their gzip requests native. The rebuilt body is plain
         * xml, so the stale content-encoding goes the way of the content-length. */
        NSMutableDictionary *body = [[aq_request_plist(original) mutableCopy] autorelease];
        if (!body) { *error = aq_error(32, @"Unsupported loginDelegates body."); return nil; }
        [body setObject:pet forKey:@"password"];
        NSString *dsid = aq_string([session objectForKey:@"adsid"]);
        if (dsid) [body setObject:dsid forKey:@"apple-id"];
        NSMutableURLRequest *req = [[original mutableCopy] autorelease];
        [req setHTTPBody:aq_encode(body)]; [req setValue:nil forHTTPHeaderField:@"Content-Length"];
        [req setValue:nil forHTTPHeaderField:@"Content-Encoding"];
        [req setValue:nil forHTTPHeaderField:@"Authorization"];
        for (NSString *k in headers) if (aq_copied(k, NO)) [req setValue:[headers objectForKey:k] forHTTPHeaderField:k];
        NSData *data = aq_send(owner, req, &response, error);
        return data ? aq_result(response, data) : nil;
    }
    CFStringRef escaped = CFURLCreateStringByAddingPercentEscapes(NULL, (CFStringRef)user, NULL,
        CFSTR("/?#%:@&=+"), kCFStringEncodingUTF8);
    NSString *url = [@"https://setup.icloud.com/setup/authenticate/" stringByAppendingString:(NSString *)escaped];
    CFRelease(escaped);
    NSMutableURLRequest *req = aq_apple_request(url, headers);
    [req setValue:aq_basic(user, pet) forHTTPHeaderField:@"Authorization"];
    NSData *auth = aq_send(owner, req, &response, error);
    if (!auth) return nil;
    if ([response statusCode] != 200)
        syslog(LOG_NOTICE, "AquaTransport iCloud token exchange failed (HTTP %ld, adapter 5)", (long)[response statusCode]);
    /* The pane validates an already-signed-in account by sending its password to
     * get_account_settings. Such a request must receive the settings document,
     * not the authenticate reply, so both spellings complete the exchange. */
    BOOL wantsSettings = [[[original URL] path] isEqual:@"/setup/login_or_create_account"] ||
        [[[original URL] path] isEqual:@"/setup/get_account_settings"];
    if (!wantsSettings || [response statusCode] != 200)
        return aq_result(response, auth);
    NSDictionary *account = aq_plist(auth);
    NSString *dsid = aq_string([aq_dict([account objectForKey:@"appleAccountInfo"]) objectForKey:@"dsid"]);
    NSString *token = aq_string([aq_dict([account objectForKey:@"tokens"]) objectForKey:@"mmeAuthToken"]);
    if (!dsid || !token) { *error = aq_error(33, @"Apple did not return iCloud account credentials."); return nil; }
    req = aq_apple_request(@"https://setup.icloud.com/setup/get_account_settings", headers);
    [req setHTTPMethod:@"POST"]; [req setValue:aq_basic(dsid, token) forHTTPHeaderField:@"Authorization"];
    for (NSString *k in [NSArray arrayWithObjects:@"User-Agent", @"X-Mme-Client-Info", @"X-Mme-Country", @"X-Mme-Timezone", @"X-APNS-Token", @"Accept-Language", nil]) {
        NSString *v = [original valueForHTTPHeaderField:k]; if (v) [req setValue:v forHTTPHeaderField:k];
    }
    [req setValue:@"false" forHTTPHeaderField:@"X-Aos-Accept-Tos"];
    NSData *data = aq_send(owner, req, &response, error);
    if (data && [response statusCode] != 200)
        syslog(LOG_NOTICE, "AquaTransport iCloud account settings rejected (HTTP %ld, adapter 5)", (long)[response statusCode]);
    return data ? aq_result(response, data) : nil;
}

@implementation AQGSAProtocol
+ (BOOL)canInitWithRequest:(NSURLRequest *)req {
    if (tf_flag("disable-icloud-gsa") || [NSURLProtocol propertyForKey:AQHandled inRequest:req]) return NO;
    /* Claim malformed IDS bodies too, so a decoding error cannot fall back to
     * submitting the original password to Apple's legacy endpoint. */
    if (aq_ids_url([req URL])) return [[req HTTPMethod] isEqual:@"POST"];
    if ([req HTTPBodyStream] || !aq_setup_url([req URL])) return NO;
    NSArray *credentials = aq_credentials(req);
    return credentials && (aq_login_url([req URL]) || aq_settings_request(req, credentials));
}
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)r { return r; }
- (void)startLoading {
    clientThread = [[NSThread currentThread] retain];
    NSInvocationOperation *op = [[NSInvocationOperation alloc] initWithTarget:self selector:@selector(work) object:nil];
    [AQQueue addOperation:op]; [op release];
}
- (BOOL)isStopped { @synchronized(self) { return stopped; } }
- (void)stopLoading { @synchronized(self) { stopped = YES; } }
- (void)dealloc { [clientThread release]; [super dealloc]; }
- (void)work {
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    if (![self isStopped]) {
        NSError *error = nil; NSDictionary *result = nil;
        @try { result = aq_bridge(self, [self request], &error); }
        @catch (NSException *exception) { error = aq_error(40, @"Unexpected authentication response."); }
        if (!result) result = [NSDictionary dictionaryWithObject:error ?: aq_error(41, @"Authentication failed.") forKey:@"error"];
        if (![self isStopped]) [self performSelector:@selector(deliver:) onThread:clientThread withObject:result waitUntilDone:NO
                                              modes:[NSArray arrayWithObjects:NSDefaultRunLoopMode, NSRunLoopCommonModes, nil]];
    }
    [pool drain];
}
- (void)deliver:(NSDictionary *)result {
    @synchronized(self) {
        if (stopped) return;
        NSError *error = [result objectForKey:@"error"];
        if (error) {
            /* Diagnostics deliberately contain no URLs, account names, bodies or headers. */
            syslog(LOG_NOTICE, "AquaTransport iCloud %s failed (code %ld)",
                [[error domain] isEqual:AQErrorDomain] ? "authentication" : "transport", (long)[error code]);
            if (tf_debug()) tf_log("iCloud GSA failed (code %ld)", (long)[error code]);
            if ([[error domain] isEqual:AQErrorDomain] && [error code] == 401) {
                BOOL ids = aq_ids_url([[self request] URL]);
                NSHTTPURLResponse *r = [[[NSHTTPURLResponse alloc] initWithURL:[[self request] URL] statusCode:ids ? 200 : 401 HTTPVersion:@"HTTP/1.1" headerFields:nil] autorelease];
                [[self client] URLProtocol:self didReceiveResponse:r cacheStoragePolicy:NSURLCacheStorageNotAllowed];
                /* Mavericks recognizes profile status 5000 as an authentication
                 * failure and allows the next password+code attempt. */
                if (ids && !stopped) [[self client] URLProtocol:self didLoadData:aq_encode(
                    [NSDictionary dictionaryWithObject:[NSNumber numberWithInt:5000] forKey:@"status"])];
                if (!stopped) [[self client] URLProtocolDidFinishLoading:self];
            } else [[self client] URLProtocol:self didFailWithError:error];
        } else {
            NSHTTPURLResponse *r = [result objectForKey:@"response"];
            /* Changed body/URL: never relay content-length, content-encoding, or cookies. */
            NSDictionary *h = [NSDictionary dictionaryWithObject:@"text/x-xml-plist" forKey:@"Content-Type"];
            NSHTTPURLResponse *mapped = [[[NSHTTPURLResponse alloc] initWithURL:[[self request] URL] statusCode:[r statusCode] HTTPVersion:@"HTTP/1.1" headerFields:h] autorelease];
            [[self client] URLProtocol:self didReceiveResponse:mapped cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            if (!stopped) [[self client] URLProtocol:self didLoadData:[result objectForKey:@"data"]];
            if (!stopped) [[self client] URLProtocolDidFinishLoading:self];
        }
        stopped = YES;
    }
}
@end

/* DAV keeps the native authentication challenge and streaming response paths.
 * Only device headers are supplied here; passwords and service tokens stay with
 * CFNetwork/AOSKit. Each redirected request must pass the host check anew. */
static BOOL aq_dav_url(NSURL *url) {
    if (![[[url scheme] lowercaseString] isEqual:@"https"] || [url password]) return NO;
    NSString *host = [[url host] lowercaseString];
    NSInteger port = [[url port] integerValue];
    /* The DAV hosts carry legacy alternate ports; keyvalueservice and
     * escrowproxy (iCloud Keychain parameters and escrow) are 443-only. */
    NSInteger legacy = 443;
    if ([host hasSuffix:@"caldav.icloud.com"]) legacy = 8443;
    else if ([host hasSuffix:@"contacts.icloud.com"]) legacy = 8843;
    if ([url port] && port != 443 && port != legacy) return NO;
    if (!host) return NO;
    NSRegularExpression *pattern = [NSRegularExpression regularExpressionWithPattern:
        @"^(p[0-9]+-)?(caldav|contacts|keyvalueservice|escrowproxy)\\.icloud\\.com$" options:0 error:NULL];
    return [pattern numberOfMatchesInString:host options:0 range:NSMakeRange(0,[host length])] == 1;
}
static NSURL *aq_dav_transport_url(NSURL *url) {
    if (!aq_dav_url(url) || ![url port] || [[url port] integerValue] == 443) return url;
    /* Preserve the escaped username and resource path. The validated authority
     * contains only a DNS host, so its last colon introduces the legacy port. */
    NSString *absolute = [url absoluteString];
    NSUInteger start = [absolute rangeOfString:@"://"].location + 3;
    NSRange rest = NSMakeRange(start, [absolute length]-start);
    NSRange delimiter = [absolute rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"/?#"] options:0 range:rest];
    NSUInteger end = delimiter.location == NSNotFound ? [absolute length] : delimiter.location;
    NSRange colon = [absolute rangeOfString:@":" options:NSBackwardsSearch range:NSMakeRange(start,end-start)];
    if (colon.location == NSNotFound) return url;
    return [NSURL URLWithString:[absolute stringByReplacingCharactersInRange:NSMakeRange(colon.location+1,end-colon.location-1) withString:@"443"]];
}
static NSArray *aq_device_header_names(void) {
    return [NSArray arrayWithObjects:@"X-Apple-I-MD", @"X-Apple-I-MD-M", @"X-Apple-I-MD-LU",
        @"X-Apple-I-MD-RINFO", @"X-Mme-Device-Id", @"X-Apple-I-SRL-NO", @"X-MMe-Client-Info",
        @"X-Apple-I-Client-Time", @"X-Apple-I-TimeZone", @"X-Apple-Locale", nil];
}
@interface AQDAVProtocol : NSURLProtocol <NSURLConnectionDelegate> {
    BOOL stopped;
    NSThread *clientThread;
    NSURLConnection *connection;
}
- (BOOL)isStopped;
- (void)prepare;
- (void)begin:(NSDictionary *)result;
@end
@implementation AQDAVProtocol
+ (BOOL)canInitWithRequest:(NSURLRequest *)r {
    return !tf_flag("disable-icloud-gsa") && ![NSURLProtocol propertyForKey:AQHandled inRequest:r] && aq_dav_url([r URL]);
}
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)r { return r; }
- (BOOL)isStopped { @synchronized(self) { return stopped; } }
- (void)stopLoading {
    @synchronized(self) { stopped = YES; [connection cancel]; [connection release]; connection = nil; }
}
- (void)dealloc { [connection cancel]; [connection release]; [clientThread release]; [super dealloc]; }
- (void)startLoading {
    clientThread = [[NSThread currentThread] retain];
    NSInvocationOperation *op = [[NSInvocationOperation alloc] initWithTarget:self selector:@selector(prepare) object:nil];
    [AQQueue addOperation:op]; [op release];
}
- (void)prepare {
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    /* This runs on the authentication queue, never CFNetwork's callback thread.
     * A short cache avoids an anisette-provider request for every DAV resource. */
    static NSDictionary *cached;
    static NSDate *expires;
    if (![self isStopped]) {
        NSError *error = nil;
        if (!cached || [expires timeIntervalSinceNow] <= 0) {
            NSDictionary *headers = aq_anisette((AQGSAProtocol *)self, &error);
            [cached release]; cached = [headers copy];
            [expires release]; expires = [[NSDate dateWithTimeIntervalSinceNow:60] retain];
        }
        NSDictionary *result = cached ? [NSDictionary dictionaryWithObject:cached forKey:@"headers"] :
            [NSDictionary dictionaryWithObject:error ?: aq_error(42, @"Could not obtain iCloud device authentication.") forKey:@"error"];
        if (![self isStopped]) [self performSelector:@selector(begin:) onThread:clientThread withObject:result waitUntilDone:NO
            modes:[NSArray arrayWithObjects:NSDefaultRunLoopMode, NSRunLoopCommonModes, nil]];
    }
    [pool drain];
}
- (void)begin:(NSDictionary *)result {
    @synchronized(self) {
        if (stopped) return;
        NSError *error = [result objectForKey:@"error"];
        if (error) { [[self client] URLProtocol:self didFailWithError:error]; [self stopLoading]; return; }
        NSMutableURLRequest *r = [[[self request] mutableCopy] autorelease];
        [NSURLProtocol setProperty:[NSNumber numberWithBool:YES] forKey:AQHandled inRequest:r];
        [r setHTTPShouldHandleCookies:NO];
        [r setURL:aq_dav_transport_url([r URL])];
        for (NSString *k in [result objectForKey:@"headers"])
            [r setValue:[[result objectForKey:@"headers"] objectForKey:k] forHTTPHeaderField:k];
        connection = [[NSURLConnection alloc] initWithRequest:r delegate:self startImmediately:NO];
        if (!connection) {
            [[self client] URLProtocol:self didFailWithError:aq_error(43, @"Could not start iCloud service request.")];
            [self stopLoading]; return;
        }
        [connection scheduleInRunLoop:[NSRunLoop currentRunLoop] forMode:NSRunLoopCommonModes];
        [connection start];
    }
}
- (NSURLRequest *)connection:(NSURLConnection *)c willSendRequest:(NSURLRequest *)r redirectResponse:(NSURLResponse *)response {
    if (!response) return r;
    @synchronized(self) {
        if (stopped) return nil;
        NSMutableURLRequest *next = [[r mutableCopy] autorelease];
        [NSURLProtocol removePropertyForKey:AQHandled inRequest:next];
        for (NSString *k in aq_device_header_names()) [next setValue:nil forHTTPHeaderField:k];
        NSURL *from = aq_dav_transport_url([[self request] URL]), *to = [next URL];
        if (![[from host] isEqual:[to host]] || ![[from scheme] isEqual:[to scheme]] ||
            ([to port] && [[to port] integerValue] != 443))
            [next setValue:nil forHTTPHeaderField:@"Authorization"];
        [[self client] URLProtocol:self wasRedirectedToRequest:next redirectResponse:response];
        [self stopLoading];
    }
    return nil;
}
- (void)connection:(NSURLConnection *)c didReceiveAuthenticationChallenge:(NSURLAuthenticationChallenge *)challenge {
    @synchronized(self) {
        if (stopped) return;
        /* Native CoreDAV chooses the credential, including X-MobileMe-AuthToken.
         * Its sender remains the real connection so credential replies reach it. */
        [[self client] URLProtocol:self didReceiveAuthenticationChallenge:challenge];
    }
}
- (void)connection:(NSURLConnection *)c didCancelAuthenticationChallenge:(NSURLAuthenticationChallenge *)challenge {
    @synchronized(self) { if (!stopped) [[self client] URLProtocol:self didCancelAuthenticationChallenge:challenge]; }
}
- (void)connection:(NSURLConnection *)c didReceiveResponse:(NSURLResponse *)response {
    @synchronized(self) {
        if (stopped) return;
        if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
            static unsigned logged;
            @synchronized([AQDAVProtocol class]) {
                if (logged++ < 8) syslog(LOG_NOTICE, "AquaTransport iCloud DAV response (HTTP %ld, adapter 7)",
                    (long)[(NSHTTPURLResponse *)response statusCode]);
            }
        }
        [[self client] URLProtocol:self didReceiveResponse:response cacheStoragePolicy:NSURLCacheStorageNotAllowed];
    }
}
- (void)connection:(NSURLConnection *)c didReceiveData:(NSData *)data {
    @synchronized(self) { if (!stopped) [[self client] URLProtocol:self didLoadData:data]; }
}
- (NSCachedURLResponse *)connection:(NSURLConnection *)c willCacheResponse:(NSCachedURLResponse *)response { return nil; }
- (void)connection:(NSURLConnection *)c didFailWithError:(NSError *)error {
    @synchronized(self) {
        if (!stopped) { syslog(LOG_NOTICE, "AquaTransport iCloud DAV transport failed (code %ld)", (long)[error code]);
            [[self client] URLProtocol:self didFailWithError:error]; [self stopLoading]; }
    }
}
- (void)connectionDidFinishLoading:(NSURLConnection *)c {
    @synchronized(self) { if (!stopped) { [[self client] URLProtocolDidFinishLoading:self]; [self stopLoading]; } }
}
@end

@interface AQMailTokenAdapter : NSObject
+ (void)install;
@end

static NSData *(*AQMailInitialResponse)(id, SEL);

static NSData *aq_mail_initial_response(id self, SEL selector) {
    NSData *native = AQMailInitialResponse(self, selector);
    if (tf_flag("disable-icloud-gsa") || ![native isKindOfClass:[NSData class]] ||
        [native length] < 5 || [native length] > 1024*1024) return native;
    /* Keep native credential retrieval and the two person-ID fields. Only the
     * three-field response carrying a modern MME token needs device data. */
    const unsigned char *bytes = [native bytes];
    NSUInteger length = [native length], separators = 0, tokenOffset = 0;
    for (NSUInteger i = 0; i < length; i++) if (!bytes[i]) { separators++; tokenOffset = i+1; }
    if (separators != 2 || tokenOffset >= length ||
        (bytes[tokenOffset] != 'E' && bytes[tokenOffset] != 'U')) return native;
    SEL accountSelector = NSSelectorFromString(@"account"), hostSelector = NSSelectorFromString(@"hostname");
    if (![self respondsToSelector:accountSelector]) return native;
    id account = ((id(*)(id,SEL))objc_msgSend)(self, accountSelector);
    if (![account respondsToSelector:hostSelector]) return native;
    NSString *hostname = aq_string(((id(*)(id,SEL))objc_msgSend)(account, hostSelector));
    const char *host = [hostname UTF8String];
    if (!host || !aq_mail_host(host, strlen(host))) return native;

    /* Mail asks synchronously on its authentication worker. Serialize and reuse
     * device data briefly for IMAP's connections and SMTP, never account tokens.
     * A provider failure stops this attempt without sending a known-incomplete
     * modern-token response to the mail server. */
    NSDictionary *headers = nil;
    NSError *error = nil;
    @synchronized([AQMailTokenAdapter class]) {
        static NSDictionary *cached;
        static NSDate *expires;
        if (!cached || [expires timeIntervalSinceNow] <= 0) {
            NSDictionary *fresh = aq_anisette(nil, &error);
            [cached release]; cached = [fresh copy];
            [expires release]; expires = [[NSDate dateWithTimeIntervalSinceNow:60] retain];
        }
        headers = [[cached retain] autorelease];
    }
    if (!headers) {
        SEL failed = NSSelectorFromString(@"setAuthenticationState:");
        if ([self respondsToSelector:failed]) ((void(*)(id,SEL,NSInteger))objc_msgSend)(self, failed, 3);
        syslog(LOG_NOTICE, "AquaTransport iCloud Mail device authentication unavailable (%ld)", (long)[error code]);
        return nil;
    }
    NSMutableData *response = [[native mutableCopy] autorelease];
    const unsigned char zero = 0;
    NSArray *fields = [NSArray arrayWithObjects:[headers objectForKey:@"X-Apple-I-MD-M"],
        [headers objectForKey:@"X-Apple-I-MD"], [headers objectForKey:@"X-MMe-Client-Info"] ?: AQClient, nil];
    for (NSString *field in fields) {
        [response appendBytes:&zero length:1];
        [response appendData:[field dataUsingEncoding:NSUTF8StringEncoding]];
    }
    return response;
}

@implementation AQMailTokenAdapter
+ (void)install {
    @synchronized(self) {
        if (AQMailInitialResponse || tf_flag("disable-icloud-gsa")) return;
        Class client = NSClassFromString(@"_MCAppleTokenSaslClient");
        SEL selector = NSSelectorFromString(@"initialResponse");
        Method method = class_getInstanceMethod(client, selector);
        char result[8] = {0};
        if (!method || method_getNumberOfArguments(method) != 2) return;
        method_getReturnType(method, result, sizeof result);
        if (strcmp(result, "@")) return;
        AQMailInitialResponse = (void *)method_getImplementation(method);
        if (!class_addMethod(client, selector, (IMP)aq_mail_initial_response, method_getTypeEncoding(method)))
            method_setImplementation(method, (IMP)aq_mail_initial_response);
        syslog(LOG_NOTICE, "AquaTransport iCloud Mail six-field ATOKEN adapter installed");
    }
}
@end

__attribute__((constructor)) static void aq_gsa_register(void) {
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    AQQueue = [[NSOperationQueue alloc] init]; [AQQueue setMaxConcurrentOperationCount:1];
    AQPending = [[NSMutableDictionary alloc] init];
    [NSURLProtocol registerClass:[AQGSAProtocol class]];
    [NSURLProtocol registerClass:[AQDAVProtocol class]];
    [AQMailTokenAdapter install];
    [pool drain];
}
