#import <Foundation/Foundation.h>
#import <CoreBluetooth/CoreBluetooth.h>
#include "macos_transport.h"
#include "advertisement.h"
#include <stdlib.h>
#include <string.h>
@interface RecoveryLink : NSObject<CBCentralManagerDelegate,CBPeripheralDelegate>
@property(nonatomic,strong) CBCentralManager *central;
@property(nonatomic,strong) CBPeripheral *peer;
@property(nonatomic,strong) CBL2CAPChannel *channel;
@property(nonatomic,strong) NSUUID *target;
@property(nonatomic) BOOL autoMatch;
@property(nonatomic) BOOL failed;
@end
@implementation RecoveryLink
- (void)centralManagerDidUpdateState:(CBCentralManager *)central {
    if(central.state==CBManagerStatePoweredOn){
        [central scanForPeripheralsWithServices:nil options:@{CBCentralManagerScanOptionAllowDuplicatesKey:@YES}];
    }else if(central.state==CBManagerStateUnauthorized||central.state==CBManagerStateUnsupported||central.state==CBManagerStatePoweredOff)self.failed=YES;
}
- (void)centralManager:(CBCentralManager *)central didDiscoverPeripheral:(CBPeripheral *)peripheral advertisementData:(NSDictionary<NSString *,id> *)data RSSI:(NSNumber *)rssi {
    (void)rssi;
    if(self.peer) return;
    BOOL hit = NO;
    if(self.autoMatch){
        NSData *m = data[CBAdvertisementDataManufacturerDataKey];
        if(m.length){
            recovery_advertisement parsed;
            hit = recovery_manufacturer_parse(m.bytes, m.length, &parsed) == 1;
        }
    } else {
        hit = [peripheral.identifier isEqual:self.target];
    }
    if(hit){
        [central stopScan];self.peer=peripheral;self.peer.delegate=self;
        [central connectPeripheral:peripheral options:nil];
    }
}
- (void)centralManager:(CBCentralManager *)central didConnectPeripheral:(CBPeripheral *)peripheral {
    (void)central;
    [peripheral openL2CAPChannel:0x82];
}
- (void)centralManager:(CBCentralManager *)central didFailToConnectPeripheral:(CBPeripheral *)peripheral error:(NSError *)error {
    (void)central;(void)peripheral;(void)error;
    self.failed=YES;
}
- (void)centralManager:(CBCentralManager *)central didDisconnectPeripheral:(CBPeripheral *)peripheral error:(NSError *)error {
    (void)central;(void)peripheral;(void)error;
    self.failed=YES;
}
- (void)peripheral:(CBPeripheral *)peripheral didOpenL2CAPChannel:(CBL2CAPChannel *)channel error:(NSError *)error {
    (void)peripheral;
    if(error||!channel){self.failed=YES;return;}
    self.channel=channel;
    [channel.inputStream open];[channel.outputStream open];
}
@end
struct recovery_mac_transport { void *retained_link; double timeout; };
static void tick(void) {
    @autoreleasepool { [[NSRunLoop mainRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.01]]; }
}
static int transfer(recovery_mac_transport *transport,void *bytes,size_t size,int writing) {
    if(!transport||(!bytes&&size))return -1;
    RecoveryLink *link=(__bridge RecoveryLink *)transport->retained_link;
    NSDate *deadline=[NSDate dateWithTimeIntervalSinceNow:transport->timeout];
    size_t offset=0;
    while(offset<size){
        if(link.failed||deadline.timeIntervalSinceNow<=0)return -1;
        NSStream *stream=writing?link.channel.outputStream:link.channel.inputStream;
        if(stream.streamStatus==NSStreamStatusError||stream.streamStatus==NSStreamStatusAtEnd||stream.streamStatus==NSStreamStatusClosed)return -1;
        BOOL ready=writing?link.channel.outputStream.hasSpaceAvailable:link.channel.inputStream.hasBytesAvailable;
        if(!ready){tick();continue;}
        size_t count=size-offset;if(count>65536)count=65536;
        NSInteger result=writing?[link.channel.outputStream write:(const uint8_t *)bytes+offset maxLength:count]:
            [link.channel.inputStream read:(uint8_t *)bytes+offset maxLength:count];
        if(result<0)return -1;
        if(!result){tick();continue;}
        offset+=(size_t)result;
    }
    return 0;
}
static int read_exact(void *context,void *bytes,size_t size){return transfer(context,bytes,size,0);}
static int write_exact(void *context,void *bytes,size_t size){return transfer(context,bytes,size,1);}
recovery_mac_transport *recovery_mac_open(const char *uuid,double timeout,recovery_stream *stream) {
    if(!uuid||!stream||timeout<=0||![NSThread isMainThread])return NULL;
    BOOL autoMatch = !strcmp(uuid,"auto");
    NSUUID *target = nil;
    if(!autoMatch){
        NSString *text=[NSString stringWithUTF8String:uuid];
        target=text?[[NSUUID alloc] initWithUUIDString:text]:nil;
        if(!target)return NULL;
    }
    RecoveryLink *link=[[RecoveryLink alloc] init];link.target=target;link.autoMatch=autoMatch;
    link.central=[[CBCentralManager alloc] initWithDelegate:link queue:dispatch_get_main_queue() options:@{CBCentralManagerOptionShowPowerAlertKey:@NO}];
    NSDate *deadline=[NSDate dateWithTimeIntervalSinceNow:timeout];
    while(!link.failed&&!link.channel&&deadline.timeIntervalSinceNow>0)tick();
    [link.central stopScan];
    if(!link.channel||link.failed){if(link.peer)[link.central cancelPeripheralConnection:link.peer];return NULL;}
    recovery_mac_transport *transport=calloc(1,sizeof(*transport));
    if(!transport){[link.central cancelPeripheralConnection:link.peer];return NULL;}
    transport->retained_link=(__bridge_retained void *)link;transport->timeout=timeout;
    stream->context=transport;stream->read_exact=read_exact;stream->write_exact=write_exact;
    return transport;
}
void recovery_mac_close(recovery_mac_transport *transport){
    if(!transport)return;
    RecoveryLink *link=(__bridge_transfer RecoveryLink *)transport->retained_link;
    [link.channel.inputStream close];[link.channel.outputStream close];
    [link.central stopScan];if(link.peer)[link.central cancelPeripheralConnection:link.peer];
    link.peer.delegate=nil;link.central.delegate=nil;
    free(transport);
}
