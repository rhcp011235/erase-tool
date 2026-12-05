#import <Cocoa/Cocoa.h>
#import <CoreBluetooth/CoreBluetooth.h>
#include "advertisement.h"
#include "pairing.h"
#include "recovery.h"
#include "crypto.h"
#include "framing.h"
#include <stdlib.h>

/*
 * Minimal native GUI wrapping the same recovery_protocol core already
 * verified live against a real iPhone (see recovery_cli). Connects to the
 * CBPeripheral discovered in THIS app's own live scan session (never a
 * remembered address across restarts), same fix as recovery_cli's "auto"
 * mode and the Android app -- the device's BLE address rotates between
 * advertising bursts.
 */

static NSColor *ColorHex(NSString *hex) {
    unsigned int value = 0;
    [[NSScanner scannerWithString:hex] scanHexInt:&value];
    return [NSColor colorWithRed:((value>>16)&255)/255.0 green:((value>>8)&255)/255.0 blue:(value&255)/255.0 alpha:1.0];
}

@interface PeerRow : NSObject
@property(nonatomic,strong) CBPeripheral *peripheral;
@property(nonatomic) int rssi;
@end
@implementation PeerRow
@end

@interface AppDelegate : NSObject <NSApplicationDelegate, CBCentralManagerDelegate, CBPeripheralDelegate,
    NSTableViewDataSource, NSTableViewDelegate>
@property(nonatomic,strong) NSWindow *window;
@property(nonatomic,strong) NSTextField *statusBadge;
@property(nonatomic,strong) NSTableView *tableView;
@property(nonatomic,strong) NSTextView *logView;
@property(nonatomic,strong) NSButton *scanButton, *configButton, *eraseButton;
@property(nonatomic,strong) CBCentralManager *central;
@property(nonatomic,strong) NSMutableArray<PeerRow *> *rows;
@property(nonatomic,strong) CBPeripheral *connectingPeripheral;
@property(nonatomic,strong) CBL2CAPChannel *channel;
@property(nonatomic) BOOL scanning, sessionActive, connectFailed;
@property(nonatomic,strong) NSButton *disconnectButton;
// A paired, config-checked session left open after "Pair + Check", so "Erase"
// can reuse it without a second pairing. heldSession/heldStream are a malloc'd
// recovery_session and the recovery_stream it points at; both must outlive the
// button click, so they are freed together in teardownHeldSession.
@property(nonatomic) BOOL sessionHeld;
@property(nonatomic,assign) void *heldSession;
@property(nonatomic,assign) void *heldStream;
@end

@implementation AppDelegate

- (void)log:(NSString *)message {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSTextStorage *storage = self.logView.textStorage;
        [storage appendAttributedString:[[NSAttributedString alloc] initWithString:
            [message stringByAppendingString:@"\n"]
            attributes:@{NSForegroundColorAttributeName: ColorHex(@"94A3B8"), NSFontAttributeName:[NSFont userFixedPitchFontOfSize:12]}]];
        [self.logView scrollRangeToVisible:NSMakeRange(storage.length, 0)];
    });
}

- (void)setStatus:(NSString *)text color:(NSString *)hex {
    dispatch_async(dispatch_get_main_queue(), ^{
        self.statusBadge.stringValue = text;
        self.statusBadge.backgroundColor = ColorHex(hex);
        self.statusBadge.drawsBackground = YES;
    });
}

- (void)updateControls {
    dispatch_async(dispatch_get_main_queue(), ^{
        BOOL hasSelection = self.tableView.selectedRow >= 0;
        // Check only when nothing is held yet; erase works off a held session or
        // a fresh selection; disconnect only when a session is actually held.
        self.configButton.enabled = hasSelection && !self.sessionActive && !self.sessionHeld;
        self.eraseButton.enabled = !self.sessionActive && (self.sessionHeld || hasSelection);
        self.disconnectButton.enabled = self.sessionHeld && !self.sessionActive;
        self.scanButton.title = self.scanning ? @"Stop scan" : @"Scan";
    });
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    self.rows = [NSMutableArray array];

    NSRect frame = NSMakeRect(0, 0, 620, 640);
    self.window = [[NSWindow alloc] initWithContentRect:frame
        styleMask:(NSWindowStyleMaskTitled|NSWindowStyleMaskClosable|NSWindowStyleMaskResizable)
        backing:NSBackingStoreBuffered defer:NO];
    self.window.title = @"Erase Tool by @rhcp011235";
    self.window.backgroundColor = ColorHex(@"000000");

    NSView *root = self.window.contentView;

    NSTextField *title = [NSTextField labelWithString:@"Erase Tool by @rhcp011235"];
    title.font = [NSFont boldSystemFontOfSize:22];
    title.textColor = ColorHex(@"E5B84B");
    title.frame = NSMakeRect(24, 590, 300, 30);
    [root addSubview:title];

    self.statusBadge = [NSTextField labelWithString:@"IDLE"];
    self.statusBadge.frame = NSMakeRect(24, 555, 120, 26);
    self.statusBadge.textColor = ColorHex(@"F8FAFC");
    self.statusBadge.bezeled = NO;
    self.statusBadge.alignment = NSTextAlignmentCenter;
    [self setStatus:@"IDLE" color:@"161B22"];
    [root addSubview:self.statusBadge];

    NSTextField *listLabel = [NSTextField labelWithString:@"Discovered devices"];
    listLabel.textColor = ColorHex(@"94A3B8");
    listLabel.font = [NSFont systemFontOfSize:12];
    listLabel.frame = NSMakeRect(24, 520, 200, 18);
    [root addSubview:listLabel];

    NSScrollView *tableScroll = [[NSScrollView alloc] initWithFrame:NSMakeRect(24, 340, 572, 170)];
    self.tableView = [[NSTableView alloc] initWithFrame:tableScroll.bounds];
    NSTableColumn *addrCol = [[NSTableColumn alloc] initWithIdentifier:@"addr"];
    addrCol.title = @"Peripheral UUID"; addrCol.width = 380;
    NSTableColumn *rssiCol = [[NSTableColumn alloc] initWithIdentifier:@"rssi"];
    rssiCol.title = @"RSSI"; rssiCol.width = 100;
    [self.tableView addTableColumn:addrCol];
    [self.tableView addTableColumn:rssiCol];
    self.tableView.dataSource = self; self.tableView.delegate = self;
    self.tableView.backgroundColor = ColorHex(@"0D1117");
    tableScroll.documentView = self.tableView;
    tableScroll.hasVerticalScroller = YES;
    [root addSubview:tableScroll];

    self.scanButton = [NSButton buttonWithTitle:@"Scan" target:self action:@selector(toggleScan)];
    self.scanButton.frame = NSMakeRect(24, 300, 180, 30);
    [root addSubview:self.scanButton];

    self.configButton = [NSButton buttonWithTitle:@"Pair + Check" target:self action:@selector(runConfig)];
    self.configButton.frame = NSMakeRect(214, 300, 180, 30);
    self.configButton.enabled = NO;
    [root addSubview:self.configButton];

    self.eraseButton = [NSButton buttonWithTitle:@"ERASE (irreversible)" target:self action:@selector(confirmErase)];
    self.eraseButton.frame = NSMakeRect(24, 260, 276, 30);
    self.eraseButton.enabled = NO;
    self.eraseButton.contentTintColor = ColorHex(@"EF4444");
    [root addSubview:self.eraseButton];

    self.disconnectButton = [NSButton buttonWithTitle:@"Disconnect" target:self action:@selector(disconnectHeld)];
    self.disconnectButton.frame = NSMakeRect(310, 260, 286, 30);
    self.disconnectButton.enabled = NO;
    [root addSubview:self.disconnectButton];

    NSTextField *logLabel = [NSTextField labelWithString:@"Log"];
    logLabel.textColor = ColorHex(@"94A3B8");
    logLabel.font = [NSFont systemFontOfSize:12];
    logLabel.frame = NSMakeRect(24, 230, 100, 18);
    [root addSubview:logLabel];

    NSScrollView *logScroll = [[NSScrollView alloc] initWithFrame:NSMakeRect(24, 24, 572, 200)];
    self.logView = [[NSTextView alloc] initWithFrame:logScroll.bounds];
    self.logView.editable = NO;
    self.logView.backgroundColor = ColorHex(@"0D1117");
    logScroll.documentView = self.logView;
    logScroll.hasVerticalScroller = YES;
    [root addSubview:logScroll];

    [self.window center];
    [self.window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];

    self.central = [[CBCentralManager alloc] initWithDelegate:self queue:dispatch_get_main_queue()
        options:@{CBCentralManagerOptionShowPowerAlertKey:@NO}];
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)app { return YES; }

#pragma mark - Table

- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView { return self.rows.count; }

- (NSView *)tableView:(NSTableView *)tableView viewForTableColumn:(NSTableColumn *)column row:(NSInteger)row {
    PeerRow *peer = self.rows[row];
    NSTextField *field = [NSTextField labelWithString:
        [column.identifier isEqualToString:@"addr"] ? peer.peripheral.identifier.UUIDString
        : [NSString stringWithFormat:@"%d dBm", peer.rssi]];
    field.textColor = ColorHex(@"F8FAFC");
    return field;
}

- (void)tableViewSelectionDidChange:(NSNotification *)notification {
    // A held session belongs to one device; picking another drops it.
    if (self.sessionHeld && !self.sessionActive) {
        [self log:@"Selection changed; dropping the held session."];
        [self teardownHeldSession];
    }
    [self updateControls];
}

#pragma mark - Scanning

- (void)toggleScan {
    if (self.scanning) { [self stopScan]; return; }
    if (self.central.state != CBManagerStatePoweredOn) {
        [self log:@"Bluetooth is not powered on."];
        return;
    }
    if (self.sessionHeld) [self teardownHeldSession];
    [self.rows removeAllObjects];
    [self.tableView reloadData];
    [self setStatus:@"SCANNING" color:@"0284C7"];
    [self log:@"Scanning for nearby recovery devices..."];
    [self.central scanForPeripheralsWithServices:nil
        options:@{CBCentralManagerScanOptionAllowDuplicatesKey:@YES}];
    self.scanning = YES;
    [self updateControls];
}

- (void)stopScan {
    if (self.scanning) { [self.central stopScan]; self.scanning = NO; }
    if (!self.sessionActive) [self setStatus:@"READY" color:@"161B22"];
    [self updateControls];
}

- (void)centralManagerDidUpdateState:(CBCentralManager *)central {
    if (central.state != CBManagerStatePoweredOn) [self log:[NSString stringWithFormat:@"Bluetooth state: %ld", (long)central.state]];
}

- (void)centralManager:(CBCentralManager *)central didDiscoverPeripheral:(CBPeripheral *)peripheral
    advertisementData:(NSDictionary<NSString *,id> *)data RSSI:(NSNumber *)rssi {
    NSData *manufacturer = data[CBAdvertisementDataManufacturerDataKey];
    if (!manufacturer.length) return;
    recovery_advertisement parsed;
    if (recovery_manufacturer_parse(manufacturer.bytes, manufacturer.length, &parsed) != 1) return;
    for (PeerRow *existing in self.rows) {
        if ([existing.peripheral.identifier isEqual:peripheral.identifier]) {
            existing.rssi = rssi.intValue;
            dispatch_async(dispatch_get_main_queue(), ^{ [self.tableView reloadData]; });
            return;
        }
    }
    PeerRow *row = [PeerRow new];
    row.peripheral = peripheral; row.rssi = rssi.intValue;
    [self.rows addObject:row];
    [self log:[NSString stringWithFormat:@"Recovery device detected: %@ RSSI=%d", peripheral.identifier.UUIDString, rssi.intValue]];
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.tableView reloadData];
        if (self.rows.count == 1) [self.tableView selectRowIndexes:[NSIndexSet indexSetWithIndex:0] byExtendingSelection:NO];
        [self updateControls];
    });
}

#pragma mark - Connect / pair / erase

- (void)confirmErase {
    BOOL held = self.sessionHeld;
    if (!held && self.tableView.selectedRow < 0) return;
    NSAlert *alert = [[NSAlert alloc] init];
    alert.messageText = @"Erase device?";
    alert.informativeText = held
        ? @"This sends the real erase command over the pairing you already established. It is irreversible. Continue?"
        : @"This will pair with the selected device and then send the real erase command. It is irreversible. Continue?";
    [alert addButtonWithTitle:@"Erase"];
    [alert addButtonWithTitle:@"Cancel"];
    if ([alert runModal] != NSAlertFirstButtonReturn) return;
    if (held) [self runEraseHeld]; else [self runEraseFresh];
}

// Connect to a selected peer and open its L2CAP channel, then hand the channel
// (or nil on failure) to `completion` on a background queue.
- (void)openChannelForPeer:(PeerRow *)peer completion:(void (^)(CBL2CAPChannel *))completion {
    [self stopScan];
    self.connectFailed = NO;
    self.channel = nil;
    [self setStatus:@"CONNECTING" color:@"F59E0B"];
    self.connectingPeripheral = peer.peripheral;
    self.connectingPeripheral.delegate = self;
    [self.central connectPeripheral:self.connectingPeripheral options:nil];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:15];
        while (!self.channel && !self.connectFailed && deadline.timeIntervalSinceNow > 0) usleep(50000);
        completion(self.channel);
    });
}

// "Pair + Check": pair, read BasicConfig, and KEEP the session open so Erase can
// reuse it. Any failure frees the allocations and tears the connection down.
- (void)runConfig {
    NSInteger row = self.tableView.selectedRow;
    if (row < 0 || row >= (NSInteger)self.rows.count || self.sessionHeld) return;
    PeerRow *peer = self.rows[row];
    self.sessionActive = YES;
    [self updateControls];
    [self openChannelForPeer:peer completion:^(CBL2CAPChannel *channel) {
        if (!channel) { [self log:@"Could not open the L2CAP channel."]; [self finishSession:NO]; return; }
        recovery_stream *stream = calloc(1, sizeof(*stream));
        recovery_session *session = calloc(1, sizeof(*session));
        if (!stream || !session) { free(stream); free(session); [self log:@"Out of memory."]; [self finishSession:NO]; return; }
        if (![self pairOverChannel:channel intoSession:session stream:stream]) {
            free(stream); free(session); [self finishSession:NO]; return;
        }
        uint32_t transaction; recovery_random(&transaction, sizeof(transaction)); transaction &= 0x7fffffff;
        recovery_profile profile;
        if (recovery_basicconfig(session, transaction, &profile)) {
            [self log:@"BasicConfig failed."];
            recovery_session_free(session); free(session); free(stream);
            [self finishSession:NO]; return;
        }
        [self log:[NSString stringWithFormat:@"RecoveryMenu=%d version=%d messaging=%d OOB=%d EACS=%d",
            profile.recovery_menu, profile.version, profile.messaging, profile.oob, profile.eacs]];
        [self log:[NSString stringWithFormat:@"Full device-reported BasicConfig: %s", profile.raw]];
        self.heldSession = session; self.heldStream = stream;
        dispatch_async(dispatch_get_main_queue(), ^{
            self.sessionHeld = YES; self.sessionActive = NO;
            [self setStatus:@"PAIRED" color:@"22C55E"];
            [self log:@"Session kept open. Erase will reuse this pairing with no second code."];
            [self updateControls];
        });
    }];
}

// "Erase" with no prior check: pair fresh, erase, tear down. recovery_erase does
// its own BasicConfig gate first, so the config check still runs before EACS.
- (void)runEraseFresh {
    NSInteger row = self.tableView.selectedRow;
    if (row < 0 || row >= (NSInteger)self.rows.count) return;
    PeerRow *peer = self.rows[row];
    self.sessionActive = YES;
    [self updateControls];
    [self openChannelForPeer:peer completion:^(CBL2CAPChannel *channel) {
        if (!channel) { [self log:@"Could not open the L2CAP channel."]; [self finishSession:NO]; return; }
        recovery_stream *stream = calloc(1, sizeof(*stream));
        recovery_session *session = calloc(1, sizeof(*session));
        if (!stream || !session) { free(stream); free(session); [self log:@"Out of memory."]; [self finishSession:NO]; return; }
        if (![self pairOverChannel:channel intoSession:session stream:stream]) {
            free(stream); free(session); [self finishSession:NO]; return;
        }
        [self setStatus:@"ERASING" color:@"EF4444"];
        uint32_t transaction; recovery_random(&transaction, sizeof(transaction)); transaction &= 0x7fffffff;
        char state[128];
        recovery_erase_result outcome = recovery_erase(session, transaction, state, sizeof(state));
        [self reportEraseOutcome:outcome state:state];
        recovery_session_free(session); free(session); free(stream);
        [self closeConnection];
    }];
}

// "Erase" reusing the session left open by "Pair + Check": no second pairing.
- (void)runEraseHeld {
    if (!self.sessionHeld || !self.heldSession) return;
    self.sessionActive = YES;
    [self updateControls];
    [self setStatus:@"ERASING" color:@"EF4444"];
    [self log:@"Sending erase over the existing pairing..."];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        recovery_session *session = (recovery_session *)self.heldSession;
        uint32_t transaction; recovery_random(&transaction, sizeof(transaction)); transaction &= 0x7fffffff;
        char state[128];
        recovery_erase_result outcome = recovery_erase(session, transaction, state, sizeof(state));
        [self reportEraseOutcome:outcome state:state];
        [self teardownHeldSession];
    });
}

- (void)disconnectHeld {
    if (!self.sessionHeld) return;
    [self log:@"Disconnecting held session."];
    [self setStatus:@"READY" color:@"161B22"];
    [self teardownHeldSession];
}

// Free a held session (and the stream it points at) and drop the connection.
- (void)teardownHeldSession {
    recovery_session *session = (recovery_session *)self.heldSession;
    recovery_stream *stream = (recovery_stream *)self.heldStream;
    self.heldSession = NULL; self.heldStream = NULL;
    if (session) { recovery_session_free(session); free(session); }
    free(stream);
    [self closeConnection];
}

- (void)closeConnection {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (self.connectingPeripheral) [self.central cancelPeripheralConnection:self.connectingPeripheral];
        self.channel = nil;
        self.connectingPeripheral = nil;
        self.sessionActive = NO;
        self.sessionHeld = NO;
        [self updateControls];
    });
}

- (void)reportEraseOutcome:(recovery_erase_result)outcome state:(const char *)state {
    if (outcome == RECOVERY_ERASE_REPORTED_SUCCESS) {
        [self log:@"Device reported EACSSuccess. Verify erase completion on its screen."];
        [self setStatus:@"DONE" color:@"22C55E"];
    } else if (outcome == RECOVERY_ERASE_NOT_SENT) {
        [self log:@"Erase was not sent: recovery configuration did not match."];
        [self setStatus:@"FAILED" color:@"EF4444"];
    } else if (outcome == RECOVERY_ERASE_REPORTED_FAILURE) {
        [self log:[NSString stringWithFormat:@"Device reported: %s", state]];
        [self setStatus:@"FAILED" color:@"EF4444"];
    } else {
        [self log:@"Erase outcome unknown after sending; inspect the device before any retry."];
        [self setStatus:@"FAILED" color:@"EF4444"];
    }
}

- (void)centralManager:(CBCentralManager *)central didConnectPeripheral:(CBPeripheral *)peripheral {
    [self log:@"Connected. Opening L2CAP channel..."];
    [peripheral openL2CAPChannel:0x82];
}
- (void)centralManager:(CBCentralManager *)central didFailToConnectPeripheral:(CBPeripheral *)peripheral error:(NSError *)error {
    [self log:[NSString stringWithFormat:@"Connection failed: %@", error.localizedDescription]];
    self.connectFailed = YES;
}
- (void)peripheral:(CBPeripheral *)peripheral didOpenL2CAPChannel:(CBL2CAPChannel *)channel error:(NSError *)error {
    if (error || !channel) {
        [self log:[NSString stringWithFormat:@"L2CAP open failed: %@", error.localizedDescription ?: @"unknown"]];
        self.connectFailed = YES;
        return;
    }
    self.channel = channel;
    [channel.inputStream open];
    [channel.outputStream open];
}

static int gui_read_exact(void *context, void *bytes, size_t size) {
    CBL2CAPChannel *channel = (__bridge CBL2CAPChannel *)context;
    size_t offset = 0;
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:30];
    while (offset < size) {
        if (deadline.timeIntervalSinceNow <= 0) return -1;
        if (channel.inputStream.streamStatus == NSStreamStatusError || channel.inputStream.streamStatus == NSStreamStatusClosed) return -1;
        if (!channel.inputStream.hasBytesAvailable) { usleep(10000); continue; }
        NSInteger n = [channel.inputStream read:(uint8_t *)bytes + offset maxLength:size - offset];
        if (n < 0) return -1;
        if (!n) { usleep(10000); continue; }
        offset += (size_t)n;
    }
    return 0;
}
static int gui_write_exact(void *context, void *bytes, size_t size) {
    CBL2CAPChannel *channel = (__bridge CBL2CAPChannel *)context;
    size_t offset = 0;
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:30];
    while (offset < size) {
        if (deadline.timeIntervalSinceNow <= 0) return -1;
        if (channel.outputStream.streamStatus == NSStreamStatusError || channel.outputStream.streamStatus == NSStreamStatusClosed) return -1;
        if (!channel.outputStream.hasSpaceAvailable) { usleep(10000); continue; }
        NSInteger n = [channel.outputStream write:(const uint8_t *)bytes + offset maxLength:size - offset];
        if (n < 0) return -1;
        if (!n) { usleep(10000); continue; }
        offset += (size_t)n;
    }
    return 0;
}

static int gui_prompt(void *context, char code[7]) {
    __unsafe_unretained AppDelegate *self_ = (__bridge AppDelegate *)context;
    __block NSString *result = nil;
    dispatch_semaphore_t sema = dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_main_queue(), ^{
        NSAlert *alert = [[NSAlert alloc] init];
        alert.messageText = @"Enter the six-digit code shown on the device";
        NSTextField *input = [[NSTextField alloc] initWithFrame:NSMakeRect(0, 0, 200, 24)];
        alert.accessoryView = input;
        [alert addButtonWithTitle:@"Submit"];
        [alert addButtonWithTitle:@"Cancel"];
        [self_.window makeFirstResponder:input];
        NSModalResponse response = [alert runModal];
        result = response == NSAlertFirstButtonReturn ? input.stringValue : nil;
        dispatch_semaphore_signal(sema);
    });
    dispatch_semaphore_wait(sema, DISPATCH_TIME_FOREVER);
    if (!result || result.length != 6) return -1;
    memcpy(code, result.UTF8String, 6);
    code[6] = 0;
    return 0;
}

// Build the stream over `channel` and run Pair-Setup into `session`. Returns YES
// on a verified, key-initialised session. Defined after the gui_* C functions so
// it can reference them; callers above reach it by ordinary method dispatch.
- (BOOL)pairOverChannel:(CBL2CAPChannel *)channel intoSession:(recovery_session *)session stream:(recovery_stream *)stream {
    stream->context = (__bridge void *)channel;
    stream->read_exact = gui_read_exact;
    stream->write_exact = gui_write_exact;
    uint8_t key[64] = {0};
    [self setStatus:@"PAIRING" color:@"0284C7"];
    [self log:@"Starting pairing..."];
    if (recovery_pair(stream, gui_prompt, (__bridge void *)self, key) || recovery_session_init(session, stream, key)) {
        [self log:@"Pairing or session setup failed."];
        recovery_zero(key, sizeof(key));
        return NO;
    }
    recovery_zero(key, sizeof(key));
    [self log:@"Secure session established."];
    return YES;
}

- (void)finishSession:(BOOL)success {
    [self setStatus:success ? @"DONE" : @"FAILED" color:success ? @"22C55E" : @"EF4444"];
    dispatch_async(dispatch_get_main_queue(), ^{
        if (self.connectingPeripheral) [self.central cancelPeripheralConnection:self.connectingPeripheral];
        self.channel = nil;
        self.connectingPeripheral = nil;
        self.sessionActive = NO;
        self.sessionHeld = NO;
        [self updateControls];
    });
}

@end

int main(void) {
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        AppDelegate *delegate = [AppDelegate new];
        app.delegate = delegate;
        [app setActivationPolicy:NSApplicationActivationPolicyRegular];
        [app run];
    }
    return 0;
}
