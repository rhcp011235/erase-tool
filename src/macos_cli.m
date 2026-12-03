#import <Foundation/Foundation.h>
#import <CoreBluetooth/CoreBluetooth.h>
#include "advertisement.h"
#include "macos_transport.h"
#include "pairing.h"
#include "recovery.h"
#include "crypto.h"
#include <termios.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static NSString *appleRecordSummary(NSData *manufacturer, BOOL *hasNearbyAction) {
    const uint8_t *bytes = manufacturer.bytes;
    NSMutableArray<NSString *> *records = [NSMutableArray array];
    for (NSUInteger offset = 2; offset < manufacturer.length;) {
        if (manufacturer.length - offset < 2 ||
            bytes[offset + 1] > manufacturer.length - offset - 2) {
            [records addObject:@"truncated"];
            break;
        }
        if (bytes[offset] == 0x0f && bytes[offset + 1] >= 2) *hasNearbyAction = YES;
        [records addObject:[NSString stringWithFormat:@"%02X/%u",
                           (unsigned)bytes[offset], (unsigned)bytes[offset + 1]]];
        offset += 2 + bytes[offset + 1];
    }
    return records.count ? [records componentsJoinedByString:@","] : @"none";
}
@interface RecoveryCentral : NSObject<CBCentralManagerDelegate>
@property(nonatomic,strong) CBCentralManager *central;
@property(nonatomic) BOOL failed;
@property(nonatomic) BOOL scanning;
@property(nonatomic) BOOL verbose;
@property(nonatomic,strong) NSMutableDictionary<NSUUID *,NSString *> *lastReport;
@property(nonatomic) NSUInteger reports;
@property(nonatomic) NSUInteger appleReports;
@property(nonatomic,strong) NSMutableSet<NSUUID *> *matches;
@end
@implementation RecoveryCentral
- (instancetype)initWithVerbose:(BOOL)verbose {
    if ((self = [super init])) {
        _verbose = verbose;
        _matches = [NSMutableSet set];
        _lastReport = [NSMutableDictionary dictionary];
        _central=[[CBCentralManager alloc] initWithDelegate:self queue:dispatch_get_main_queue() options:@{CBCentralManagerOptionShowPowerAlertKey:@NO}];
    }
    return self;
}
- (void)centralManagerDidUpdateState:(CBCentralManager *)central {
    if(central.state==CBManagerStatePoweredOn){
        // Diagnostic scans need updates from peripherals already seen in this scan.
        [central scanForPeripheralsWithServices:nil options:@{CBCentralManagerScanOptionAllowDuplicatesKey:@(self.verbose)}];
        self.scanning=YES;
        if (self.verbose) fputs("CoreBluetooth scan started.\n", stderr);
    }else if(central.state==CBManagerStateUnauthorized||central.state==CBManagerStateUnsupported||central.state==CBManagerStatePoweredOff){
        fprintf(stderr,"Bluetooth unavailable (CoreBluetooth state %ld).\n",(long)central.state);
        self.failed=YES;
    }
}
- (void)centralManager:(CBCentralManager *)central didDiscoverPeripheral:(CBPeripheral *)peripheral advertisementData:(NSDictionary<NSString *,id> *)advertisement RSSI:(NSNumber *)rssi {
    (void)central;
    ++self.reports;
    NSData *manufacturer=advertisement[CBAdvertisementDataManufacturerDataKey];
    NSUInteger length = manufacturer.length;
    const uint8_t *bytes = manufacturer.bytes;
    int company = length >= 2 ? bytes[0] | (bytes[1] << 8) : -1;
    if (company == 0x004c) ++self.appleReports;
    recovery_advertisement parsed;
    int match = recovery_manufacturer_parse(bytes, length, &parsed);
    if (self.verbose) {
        NSString *result = !manufacturer ? @"no-manufacturer-data" :
            length < 2 ? @"unsupported-length" :
            match == 1 ? @"match" : match < 0 ? @"malformed" : @"no-match";
        NSString *companyText = company >= 0 ? [NSString stringWithFormat:@"0x%04X", (unsigned)company] : @"none";
        NSString *summary = [NSString stringWithFormat:@"company=%@ bytes=%lu filter=%@",
            companyText, (unsigned long)length, result];
        NSString *localName = advertisement[CBAdvertisementDataLocalNameKey];
        if (localName.length) {
            NSData *encodedName = [NSJSONSerialization dataWithJSONObject:localName
                options:NSJSONWritingFragmentsAllowed error:nil];
            if (encodedName) {
                NSString *name = [[NSString alloc] initWithData:encodedName encoding:NSUTF8StringEncoding];
                summary = [summary stringByAppendingFormat:@" name=%@", name];
            }
        }
        if (company == 0x004c) {
            BOOL hasNearbyAction = NO;
            NSString *records = appleRecordSummary(manufacturer, &hasNearbyAction);
            summary = [summary stringByAppendingFormat:@" records(type/length)=%@",
                       records];
            if (hasNearbyAction && match != 1) {
                summary = [summary stringByAppendingString:@" nearby-action-candidate"];
            }
        }
        NSUUID *identifier = peripheral.identifier;
        if (![self.lastReport[identifier] isEqualToString:summary]) {
            self.lastReport[identifier] = summary;
            fprintf(stderr, "%s RSSI=%d %s\n", identifier.UUIDString.UTF8String,
                    rssi.intValue, summary.UTF8String);
        }
    }
    if (match == 1) {
        if ([self.matches containsObject:peripheral.identifier]) return;
        [self.matches addObject:peripheral.identifier];
        printf("%s RSSI=%d flags=%02X\n",peripheral.identifier.UUIDString.UTF8String,rssi.intValue,parsed.flags);
        fflush(stdout);
    }
}
@end
#ifndef RECOVERY_SCAN_ONLY
static int prompt(void *context,char code[7]) {
    (void)context;
    struct termios original,hidden;
    if(tcgetattr(STDIN_FILENO,&original))return -1;
    hidden=original;hidden.c_lflag&=~ECHO;
    fputs("Enter the six-digit code on the selected device: ",stdout);fflush(stdout);
    if(tcsetattr(STDIN_FILENO,TCSAFLUSH,&hidden))return -1;
    char line[32]={0};char *read=fgets(line,sizeof(line),stdin);
    tcsetattr(STDIN_FILENO,TCSAFLUSH,&original);putchar('\n');
    size_t size=read?strcspn(line,"\r\n"):0;
    int result=-1;if(size==6){memcpy(code,line,6);code[6]=0;result=0;}
    recovery_zero(line,sizeof(line));return result;
}
static int run_peer(const char *uuid,int erase) {
    recovery_stream stream={0};recovery_session session={0};uint8_t key[64]={0};
    recovery_mac_transport *transport=recovery_mac_open(uuid,30,&stream);
    if(!transport){fputs("Could not open the selected recovery channel.\n",stderr);return 1;}
    int result=1;
    if(recovery_pair(&stream,prompt,NULL,key)||recovery_session_init(&session,&stream,key)){
        fputs("Pairing or session setup failed.\n",stderr);goto done;
    }
    recovery_zero(key,sizeof(key));uint32_t transaction;
    if(recovery_random(&transaction,sizeof(transaction)))goto done;
    transaction&=0x7fffffff;
    if(!erase){
        recovery_profile profile;
        if(recovery_basicconfig(&session,transaction,&profile)){fputs("BasicConfig failed.\n",stderr);goto done;}
        printf("RecoveryMenu=%d version=%d messaging=%d OOB=%d EACS=%d\n",profile.recovery_menu,profile.version,profile.messaging,profile.oob,profile.eacs);
        printf("Full device-reported BasicConfig: %s\n",profile.raw);result=0;
    }else{
        char state[128];recovery_erase_result outcome=recovery_erase(&session,transaction,state,sizeof(state));
        if(outcome==RECOVERY_ERASE_REPORTED_SUCCESS){puts("Device reported EACSSuccess. Verify erase completion on its screen.");result=0;}
        else if(outcome==RECOVERY_ERASE_NOT_SENT)fputs("Erase was not sent: recovery configuration did not match.\n",stderr);
        else if(outcome==RECOVERY_ERASE_REPORTED_FAILURE)fprintf(stderr,"Device reported: %s\n",state);
        else {fputs("Erase outcome unknown after sending; inspect the device before any retry.\n",stderr);result=3;}
    }
done:
    recovery_zero(key,sizeof(key));recovery_session_free(&session);recovery_mac_close(transport);return result;
}
#endif

int main(int argc,char **argv){
    @autoreleasepool {
#ifdef RECOVERY_SCAN_ONLY
        if (argc < 2 || strcmp(argv[1], "scan")) {
            puts("Usage: recovery_scan scan [seconds] [--verbose]");
            return argc == 1 ? 0 : 2;
        }
#else
        int scan=argc>=2&&!strcmp(argv[1],"scan"),config=argc>=2&&!strcmp(argv[1],"config");
        int erase=argc>=2&&!strcmp(argv[1],"erase");
        if(!scan&&!config&&!erase){
            puts("Usage: recovery_cli scan [seconds] [--verbose]\n       recovery_cli config UUID\n       recovery_cli erase UUID --confirm-erase");
            return argc==1?0:2;
        }
        if(!scan){
            if(argc!=(erase?4:3)||(erase&&strcmp(argv[3],"--confirm-erase")))return 2;
            NSString *uuid=[NSString stringWithUTF8String:argv[2]];
            if(!uuid||(strcmp(argv[2],"auto")&&![[NSUUID alloc] initWithUUIDString:uuid]))return 2;
            if(erase)printf("Erase target %s. All device data will be deleted.\n",argv[2]);
            return run_peer(argv[2],erase);
        }
#endif
        unsigned long seconds = 20;
        BOOL verbose = NO, haveDuration = NO;
        for (int i = 2; i < argc; ++i) {
            if (!strcmp(argv[i], "--verbose") && !verbose) {
                verbose = YES;
            } else if (!haveDuration) {
                char *end;
                seconds = strtoul(argv[i], &end, 10);
                if (!argv[i][0] || *end || seconds < 1 || seconds > 300) return 2;
                haveDuration = YES;
            } else {
                return 2;
            }
        }
        RecoveryCentral *client = [[RecoveryCentral alloc] initWithVerbose:verbose];
        NSRunLoop *loop = NSRunLoop.mainRunLoop;
        NSProcessInfo *process = NSProcessInfo.processInfo;
        NSTimeInterval readyDeadline = process.systemUptime + 5;
        while (!client.failed && !client.scanning && process.systemUptime < readyDeadline) {
            @autoreleasepool {
                [loop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
            }
        }
        NSTimeInterval scanDeadline = process.systemUptime + seconds;
        while (client.scanning && !client.failed && process.systemUptime < scanDeadline) {
            @autoreleasepool {
                [loop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
            }
        }
        [client.central stopScan];
        fprintf(stderr, "BLE reports: %lu, Apple manufacturer reports: %lu, matching devices: %lu\n",
                (unsigned long)client.reports, (unsigned long)client.appleReports,
                (unsigned long)client.matches.count);
        if (!client.failed && !client.scanning)
            fputs("CoreBluetooth did not become ready within 5 seconds.\n", stderr);
        return client.failed || !client.scanning ? 1 : 0;
    }
}
