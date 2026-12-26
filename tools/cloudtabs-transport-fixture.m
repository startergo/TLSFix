#define main AQCloudTabsAuthMain
#include "../src/mac/cloudtabs/authorize.m"
#undef main
#include <assert.h>
/* Upstream's fixture here completes a code-only sign-in from a pending session its broker
 * retained for a replacement process (schmonz, 2026-12-01). This fork's adapter keeps the
 * challenge in the process that asked for it (docs/ICLOUD.md), so what is checked instead is
 * what the helper makes of a completed session: the account identifiers it saves for the
 * worker, and their validation -- a DsPrsId that is not a short run of digits is refused. */
static void AQTestCredentials(void) {
    NSDictionary *session=@{ @"adsid":@"12345", @"DsPrsId":@67890,
        @"t":@{@"com.apple.gs.idms.pet":@{@"token":@"fake-pet"}} };
    NSDictionary *credentials=AQCloudTabsCredentials(session,@"39949667");
    assert([[credentials objectForKey:@"pet"] isEqual:@"fake-pet"]);
    assert([[credentials objectForKey:@"adsid"] isEqual:@"12345"]);
    assert([[credentials objectForKey:@"dsid"] isEqual:@"67890"]);
    assert([[credentials objectForKey:@"localAccountDSID"] isEqual:@"39949667"]);
    assert(!AQCloudTabsCredentials(@{@"adsid":@"12345",@"DsPrsId":@"not-a-dsid",@"t":[session objectForKey:@"t"]},@"39949667"));
    assert(!AQCloudTabsCredentials(session,@"not-a-dsid"));
}
@interface AQTransportFixture : NSURLProtocol @end
@implementation AQTransportFixture
+ (BOOL)canInitWithRequest:(NSURLRequest *)request {(void)request;return YES;}
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request {return request;}
- (void)stopLoading {}
- (void)startLoading {
    BOOL validation=[self.request.URL.path isEqual:@"/grandslam/GsService2/validate"];
    assert(validation || [self.request.HTTPMethod isEqual:@"POST"]);
    NSDictionary *headers=nil;NSData *data=self.request.HTTPBody?:[NSData data];
    if(validation) {
        assert([[self.request valueForHTTPHeaderField:@"security-code"] isEqual:@"123456"]);
        data=aq_encode(@{@"ec":@0});
        headers=@{@"X-Apple-PE-Token":@"Y29tLmFwcGxlLmdzLmlkbXMucGV0OmZha2UtcGV0"};
    }
    NSHTTPURLResponse *response=[[[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:headers] autorelease];
    [[self client] URLProtocol:self didReceiveResponse:response cacheStoragePolicy:NSURLCacheStorageNotAllowed];
    [[self client] URLProtocol:self didLoadData:data];
    [[self client] URLProtocolDidFinishLoading:self];
}
@end
int main(int argc,char **argv) { @autoreleasepool {
    NSURL *url=[NSURL URLWithString:@"https://gsa.apple.com/grandslam/GsService2"];
    NSHTTPURLResponse *ok=[[[NSHTTPURLResponse alloc] initWithURL:url statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:nil] autorelease];
    NSHTTPURLResponse *unavailable=[[[NSHTTPURLResponse alloc] initWithURL:url statusCode:503 HTTPVersion:@"HTTP/1.1" headerFields:nil] autorelease];
    for(NSNumber *code in @[@(-20101),@(-22406),@(-49999)]) {AQObserveLoginFailure(ok,@{@"ec":code});assert(AQIncorrectCredentials);}
    AQObserveLoginFailure(ok,@{@"ec":@(-22421),@"hsc":@434});assert(!AQIncorrectCredentials);
    AQObserveLoginFailure(ok,@{@"ec":@(-22421),@"hsc":@401});assert(AQIncorrectCredentials);
    AQObserveLoginFailure(unavailable,@{});assert(!AQIncorrectCredentials);
    [NSURLProtocol registerClass:[AQTransportFixture class]];
    AQTestCredentials();
    return AQCloudTabsAuthMain(argc,argv);
} }
