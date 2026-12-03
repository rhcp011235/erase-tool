#include "windows_usb.h"
#include "windows_hci.h"
#include "advertisement.h"
#include "windows_stream.h"
#include "pairing.h"
#include "recovery.h"
#include "crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static void event(void *context, const uint8_t *p, size_t n) {
    (void)context;
    if (n < 4 || p[0] != 0x3e || p[2] != 2) return;
    size_t offset = 4;
    for (unsigned i = 0; i < p[3]; ++i) {
        if (n - offset < 9) return;
        const uint8_t *record = p + offset;
        size_t length = record[8];
        if (length + 10 > n - offset) return;
        recovery_advertisement adv;
        if (recovery_advertisement_parse(record + 9, length, &adv) == 1) {
            printf("%02X:%02X:%02X:%02X:%02X:%02X type=%u RSSI=%d flags=%02X\n",
                record[7], record[6], record[5], record[4], record[3], record[2],
                record[1], (int)(int8_t)record[9 + length], adv.flags);
            fflush(stdout);
        }
        offset += length + 10;
    }
}
static int command(recovery_windows_hci *hci, uint16_t opcode, const void *data, size_t size);
typedef struct { int found; uint8_t address[6]; uint8_t address_type; } auto_match;
static void scan_match_event(void *context, const uint8_t *p, size_t n) {
    auto_match *match = context;
    if (match->found) return;
    if (n < 4 || p[0] != 0x3e || p[2] != 2) return;
    size_t offset = 4;
    for (unsigned i = 0; i < p[3] && !match->found; ++i) {
        if (n - offset < 9) return;
        const uint8_t *record = p + offset;
        size_t length = record[8];
        if (length + 10 > n - offset) return;
        recovery_advertisement adv;
        if (recovery_advertisement_parse(record + 9, length, &adv) == 1) {
            match->found = 1;
            match->address_type = record[1];
            memcpy(match->address, record + 2, 6);
        }
        offset += length + 10;
    }
}
/* Address/type passed between separate `scan` and `config`/`erase` invocations can go stale:
   recovery-mode devices commonly rotate their BLE address between advertising bursts, the
   same way CoreBluetooth identifiers did on macOS. Scanning and connecting inside one
   continuous HCI session avoids that race. */
static int auto_find(recovery_windows_hci *hci, uint32_t timeout_ms, uint8_t address[6], uint8_t *address_type) {
    const uint8_t parameters[] = {0,0x60,0,0x30,0,0,0};
    const uint8_t enable[] = {1,1}, disable[] = {0,0};
    uint8_t status;
    if (command(hci, 0x200b, parameters, sizeof(parameters)) || command(hci, 0x200c, enable, sizeof(enable)))
        return -1;
    auto_match match = {0};
    ULONGLONG start = GetTickCount64();
    int result = -1;
    while (GetTickCount64() - start < timeout_ms) {
        if (recovery_windows_hci_poll(hci, scan_match_event, &match)) break;
        if (match.found) { result = 0; break; }
    }
    recovery_windows_hci_command(hci, 0x200c, disable, sizeof(disable), 3000, &status, NULL, NULL);
    if (result) { SetLastError(ERROR_TIMEOUT); return -1; }
    memcpy(address, match.address, 6);
    *address_type = match.address_type;
    fprintf(stderr, "Matched %02X:%02X:%02X:%02X:%02X:%02X type=%u, connecting immediately...\n",
        address[5],address[4],address[3],address[2],address[1],address[0], *address_type);
    return 0;
}
static int command(recovery_windows_hci *hci, uint16_t opcode, const void *data, size_t size) {
    uint8_t status = 255;
    if (recovery_windows_hci_command(hci, opcode, data, size, 3000, &status, event, NULL)) {
        fprintf(stderr, "HCI %04X transport failure: Windows error %lu\n", opcode, (unsigned long)GetLastError());
        return -1;
    }
    if (status) { fprintf(stderr, "HCI %04X controller status %02X\n", opcode, status); return -1; }
    return 0;
}
static int prompt(void *context,char code[7]) {
    (void)context;
    HANDLE input=GetStdHandle(STD_INPUT_HANDLE);DWORD mode;
    if(!GetConsoleMode(input,&mode))return -1;
    fputs("Enter the six-digit code on the selected device: ",stdout);fflush(stdout);
    if(!SetConsoleMode(input,mode&~ENABLE_ECHO_INPUT))return -1;
    char line[32]={0};char *read=fgets(line,sizeof(line),stdin);
    SetConsoleMode(input,mode);putchar('\n');
    size_t length=read?strcspn(line,"\r\n"):0;
    int result=-1;
    if(length==6){memcpy(code,line,6);code[6]=0;result=0;}
    recovery_zero(line,sizeof(line));return result;
}
static int run_peer(recovery_windows_hci *hci,const uint8_t address_in[6],uint8_t type_in,int auto_mode,int erase) {
    recovery_windows_connection connection={0};
    recovery_windows_channel *channel=calloc(1,sizeof(*channel));
    recovery_windows_stream stream_state={0};recovery_stream stream={0};recovery_session session={0};
    uint8_t key[64]={0};int result=1;
    uint8_t address[6];memcpy(address,address_in,6);uint8_t type=type_in;
    if(!channel)return 1;
    if(auto_mode&&auto_find(hci,20000,address,&type))goto done;
    if(recovery_windows_connect(&connection,hci,address,type,12000))goto done;
    /* Conservative LE ACL fragment size accepted by legacy controllers. */
    if(recovery_windows_channel_open(channel,&connection,27,8000)||
       recovery_windows_stream_init(&stream_state,channel,30000,&stream)||
       recovery_pair(&stream,prompt,NULL,key)||recovery_session_init(&session,&stream,key))goto done;
    recovery_zero(key,sizeof(key));
    uint32_t transaction;
    if(recovery_random(&transaction,sizeof(transaction)))goto done;
    transaction&=0x7fffffff;
    if(!erase){
        recovery_profile profile;
        if(recovery_basicconfig(&session,transaction,&profile))goto done;
        printf("RecoveryMenu=%d version=%d messaging=%d OOB=%d EACS=%d\n",profile.recovery_menu,profile.version,profile.messaging,profile.oob,profile.eacs);
        printf("Full device-reported BasicConfig: %s\n",profile.raw);
        result=0;
    }else{
        char state[128];recovery_erase_result outcome=recovery_erase(&session,transaction,state,sizeof(state));
        if(outcome==RECOVERY_ERASE_REPORTED_SUCCESS){puts("Device reported EACSSuccess. Verify erase completion on its screen.");result=0;}
        else if(outcome==RECOVERY_ERASE_NOT_SENT)fputs("Erase was not sent: configuration or authentication failed.\n",stderr);
        else if(outcome==RECOVERY_ERASE_REPORTED_FAILURE)fprintf(stderr,"Device reported: %s\n",state);
        else {fputs("Erase outcome unknown after sending; inspect the device before any retry.\n",stderr);result=3;}
    }
done:
    if(result==1)fprintf(stderr,"Operation failed (Windows error %lu).\n",(unsigned long)GetLastError());
    recovery_zero(key,sizeof(key));recovery_session_free(&session);recovery_windows_stream_free(&stream_state);
    recovery_windows_channel_free(channel);free(channel);
    if(connection.connected)recovery_windows_disconnect(&connection);
    return result;
}
int main(int argc, char **argv) {
    int scan=argc>=2&&!strcmp(argv[1],"scan"),erase=argc>=2&&!strcmp(argv[1],"erase");
    int config=argc>=2&&!strcmp(argv[1],"config");
    uint8_t address[6]={0},address_type=0;int auto_mode=0;
    unsigned long seconds=20;
    if(!scan&&!erase&&!config){puts("Usage: recovery_cli scan [seconds]\n       recovery_cli config auto|ADDRESS TYPE\n       recovery_cli erase auto|ADDRESS TYPE --confirm-erase");return argc==1?0:2;}
    if(scan){
        if(argc>3)return 2;
        if(argc==3){char *end;seconds=strtoul(argv[2],&end,10);if(!argv[2][0]||*end||seconds<1||seconds>300)return 2;}
    }else if(argc>=3&&!strcmp(argv[2],"auto")){
        if(argc!=(erase?4:3)||(erase&&strcmp(argv[3],"--confirm-erase")))return 2;
        auto_mode=1;
        if(erase)puts("Erase target: first matching recovery device found during scan. All device data will be deleted.");
    }else{
        if(argc!=(erase?5:4)||(erase&&strcmp(argv[4],"--confirm-erase")))return 2;
        unsigned octets[6];char trailing;
        if(sscanf(argv[2],"%2x:%2x:%2x:%2x:%2x:%2x%c",octets,octets+1,octets+2,octets+3,octets+4,octets+5,&trailing)!=6||strlen(argv[2])!=17)return 2;
        for(unsigned i=0;i<6;++i)address[5-i]=(uint8_t)octets[i];
        if(strcmp(argv[3],"0")&&strcmp(argv[3],"1"))return 2;
        address_type=(uint8_t)(argv[3][0]-'0');
        if(erase)printf("Erase target %s (address type %u). All device data will be deleted.\n",argv[2],address_type);
    }
    recovery_usb *usb = recovery_usb_discover();
    if (!usb) { fprintf(stderr, "No compatible WinUSB Bluetooth adapter: %lu\n", (unsigned long)GetLastError()); return 1; }
    recovery_windows_hci hci = {0};
    hci.usb = usb;
    int result = 1;
    const uint8_t event_mask[] = {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x3f};
    const uint8_t le_mask[] = {0xff,0x1f,0,0,0,0,0,0};
    /* Passive legacy scanning, public own address, no whitelist. */
    const uint8_t parameters[] = {0,0x60,0,0x30,0,0,0};
    const uint8_t enable[] = {1,1}, disable[] = {0,0};
    if (command(&hci, 0x0c03, NULL, 0) || command(&hci, 0x0c01, event_mask, sizeof(event_mask)) ||
        command(&hci, 0x2001, le_mask, sizeof(le_mask))) goto done;
    if(!scan){result=run_peer(&hci,address,address_type,auto_mode,erase);goto done;}
    if(command(&hci,0x200b,parameters,sizeof(parameters))||command(&hci,0x200c,enable,sizeof(enable)))goto done;
    result = 0;
    ULONGLONG start = GetTickCount64();
    while (GetTickCount64() - start < seconds * 1000) {
        if (recovery_windows_hci_poll(&hci, event, NULL)) {
            fprintf(stderr, "Scan read failed: %lu\n", (unsigned long)GetLastError());
            result = 1; break;
        }
    }
    if (command(&hci, 0x200c, disable, sizeof(disable))) result = 1;
done:
    recovery_usb_close(usb);
    return result;
}
