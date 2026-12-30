#include "Ath9kAuthDiagnostics.h"
#include <string.h>
static int hexStatus(const char *p,uint32_t *status){
    uint32_t value=0;for(unsigned i=0;i<8;++i){unsigned digit;const unsigned char ch=(unsigned char)p[i];
        if(ch>='0'&&ch<='9')digit=ch-'0';else if(ch>='a'&&ch<='f')digit=ch-'a'+10;
        else if(ch>='A'&&ch<='F')digit=ch-'A'+10;else return 0;
        value=(value<<4)|digit;}*status=value;return 1;
}
static void increment(uint32_t *value){if(*value!=UINT32_MAX)++*value;}
static int hex16(const char *p,uint32_t *value){
    uint32_t result=0;for(unsigned i=0;i<4;++i){unsigned ch=(unsigned char)p[i],digit;
        if(ch>='0'&&ch<='9')digit=ch-'0';else if(ch>='a'&&ch<='f')digit=ch-'a'+10;
        else if(ch>='A'&&ch<='F')digit=ch-'A'+10;else return 0;
        result=(result<<4)|digit;}*value=result;return 1;
}
void Ath9kAuthDiagnosticReset(Ath9kAuthDiagnostic *s){if(s)memset(s,0,sizeof(*s));}
static void classify(Ath9kAuthDiagnostic *s){
    const char elapsedPrefix[]="ATH9K-AUTH-ELAPSED ";const size_t elapsedAt=sizeof(elapsedPrefix)-1;
    if(strlen(s->line)==elapsedAt+10&&!strncmp(s->line,elapsedPrefix,elapsedAt)){
        const char *p=s->line+elapsedAt;uint32_t elapsed;
        if(p[1]!=' '||!hexStatus(p+2,&elapsed))return;
        uint32_t *maximum=p[0]=='S'?&s->longestScanMs:p[0]=='R'?&s->longestRadioPreparationMs:
            p[0]=='A'?&s->longestAuthAndAssociationMs:NULL;
        if(maximum&&elapsed>*maximum)*maximum=elapsed;
        return;
    }
    const char framePrefix[]="ATH9K-AUTH-FRAME ";const size_t frameAt=sizeof(framePrefix)-1;
    if(strlen(s->line)==frameAt+16&&!strncmp(s->line,framePrefix,frameAt)){
        const char *p=s->line+frameAt;uint32_t algorithm,transaction,status;
        if(!strchr("QTANR",p[0])||p[1]!=' '||p[6]!=' '||p[11]!=' '||
           !hex16(p+2,&algorithm)||!hex16(p+7,&transaction)||!hex16(p+12,&status)||
           algorithm!=3)return;
        if(p[0]=='R'){s->saeLastRXTransaction=transaction;s->saeLastRXStatus=status;}
        if(transaction!=1&&transaction!=2)return;
        if(p[0]=='Q'||p[0]=='T')increment(transaction==1?&s->saeCommitRequests:&s->saeConfirmRequests);
        if(p[0]=='T')increment(&s->saeRetries);
        if(p[0]=='A')increment(transaction==1?&s->saeCommitACK:&s->saeConfirmACK);
        if(p[0]=='N')increment(transaction==1?&s->saeCommitNoACK:&s->saeConfirmNoACK);
        return;
    }
    if(!strcmp(s->line,"ATH9K-AUTH-IDENTITY 1")){s->identity=1;return;}
    if(!strcmp(s->line,"ATH9K-AUTH-IDENTITY 2")){
        s->identity=2;if(s->priority<95){s->cause=11;s->priority=95;}return;
    }
    const char statePrefix[]="ATH9K-AUTH-STATE ";const size_t stateAt=sizeof(statePrefix)-1;
    const char errorPrefix[]="ATH9K-DRIVER-ERROR ";const size_t errorAt=sizeof(errorPrefix)-1;
    if(strlen(s->line)==stateAt+2&&!strncmp(s->line,statePrefix,stateAt)&&
       s->line[stateAt]>='0'&&s->line[stateAt]<='1'&&s->line[stateAt+1]>='0'&&s->line[stateAt+1]<='9'){
        unsigned state=(unsigned)(s->line[stateAt]-'0')*10+(unsigned)(s->line[stateAt+1]-'0');
        if(state&&state<=11){s->runtimeState=state;
            if(state==3||state==10||state==11)s->authenticated=0;
            if(state==2)increment(&s->scans);else if(state==3)increment(&s->authRequests);
            else if(state==4)increment(&s->authReady);else if(state==5)increment(&s->authResponses);
            else if(state==7)increment(&s->associationResponses);}
        return;
    }
    if(strlen(s->line)==errorAt+11&&!strncmp(s->line,errorPrefix,errorAt)&&s->line[errorAt+2]==' '&&
       s->line[errorAt]>='0'&&s->line[errorAt]<='1'&&s->line[errorAt+1]>='0'&&s->line[errorAt+1]<='9'){
        const unsigned op=(unsigned)(s->line[errorAt]-'0')*10+(unsigned)(s->line[errorAt+1]-'0');
        uint32_t status=0;if(op<=12&&hexStatus(s->line+errorAt+3,&status)){s->operation=op+1;s->operationStatus=status;}
        return;
    }
    const char *event=s->line;
    if(event[0]=='e'&&event[1]=='n'){
        const size_t digits=strspn(event+2,"0123456789");
        if(digits&&digits<=6&&!strncmp(event+2+digits,": ",2))event+=4+digits;
    }
    const char connected[]="CTRL-EVENT-CONNECTED - Connection to ";
    if(!strncmp(event,connected,sizeof(connected)-1)){
        const char *mac=event+sizeof(connected)-1;
        int valid=strlen(mac)>=17;
        for(unsigned i=0;valid&&i<17;++i)
            valid=i%3==2?mac[i]==':':strchr("0123456789abcdefABCDEF",mac[i])!=NULL;
        if(valid&&!strncmp(mac+17," completed ",11)){
            s->runtimeState=9;s->authenticated=1;s->operation=s->operationStatus=0;}
    }
    const char disconnected[]="CTRL-EVENT-DISCONNECTED ";
    if(!strncmp(event,disconnected,sizeof(disconnected)-1)){s->runtimeState=10;s->authenticated=0;}
    unsigned cause=0,status=0,priority=0;
    const char prefix[]="ATH9K-AUTH-ERROR ";const size_t k=sizeof(prefix)-1;
    if(strlen(s->line)==k+10&&!strncmp(s->line,prefix,k)&&s->line[k]>='1'&&s->line[k]<='4'&&s->line[k+1]==' '){
        unsigned valid=1;cause=(unsigned)(s->line[k]-'0');
        for(size_t i=k+2;i<k+10;++i){const unsigned char ch=(unsigned char)s->line[i];unsigned digit=0;
            if(ch>='0'&&ch<='9')digit=ch-'0';
            else if(ch>='a'&&ch<='f')digit=ch-'a'+10;
            else if(ch>='A'&&ch<='F')digit=ch-'A'+10;
            else{valid=0;break;}
            status=(status<<4)|digit;
        }
        if(valid)priority=100;
    }
    else if(strstr(s->line,"Failed to read or parse configuration")){cause=5;priority=80;}
    else if(strstr(s->line,"Failed to initialize control interface")||
            strstr(s->line,"ctrl_iface path is too long")){cause=6;priority=80;}
    else if(!strncmp(s->line,"OpenSSL:",8)&&strstr(s->line,"Failed")){cause=7;priority=80;}
    else if(strstr(s->line,"Failed to initialize driver interface")){cause=8;priority=40;}
    else if(!strcmp(s->line,"Failed to initialize wpa_supplicant")){cause=9;priority=30;}
    else if(strstr(s->line,"Unsupported driver 'ath9kmac'")){cause=10;priority=90;}
    if(priority&&priority>=s->priority){s->cause=cause;s->ioStatus=status;s->priority=priority;}
}
const char *Ath9kAuthDiagnosticState(const Ath9kAuthDiagnostic *s){
    switch(s?s->runtimeState:0){
    case 1:return "Scan requested.";
    case 2:return "Scan finished and results were delivered to the authenticator.";
    case 3:return "Authentication accepted. Waiting for radio calibration and frame queuing.";
    case 4:return "Authentication frame queued. Waiting for a response.";
    case 5:return "Authentication response received. The authenticator will validate it.";
    case 6:return "Association requested.";
    case 7:return "Association response received.";
    case 8:return "Port authorization requested. Waiting for the link.";
    case 9:return "The authenticator reported a connection. Check the driver link and DHCP.";
    case 10:return "The authenticator reported a disconnection.";
    case 11:return "The driver event queue overflowed.";
    default:return "Waiting for the authenticator.";
    }
}
void Ath9kAuthDiagnosticFeed(Ath9kAuthDiagnostic *s,const void *input,size_t n){
    if(!s||(!input&&n))return;
    const unsigned char *p=input;
    for(size_t i=0;i<n;++i){
        if(p[i]=='\n'){
            if(!s->dropping){s->line[s->used]=0;classify(s);}
            memset(s->line,0,sizeof(s->line));s->used=0;s->dropping=0;continue;
        }
        if(s->dropping)continue;
        if(!p[i]||s->used+1>=sizeof(s->line)){memset(s->line,0,sizeof(s->line));s->used=0;s->dropping=1;continue;}
        if(p[i]!='\r')s->line[s->used++]=(char)p[i];
    }
}
const char *Ath9kAuthDiagnosticDetail(const Ath9kAuthDiagnostic *s){
    switch(s?s->cause:0){
    case 1:return "The Ath9kMac driver was not found.";
    case 2:return "macOS refused to open the IOUserClient.";
    case 3:return "The driver refused to grant control to the authenticator.";
    case 4:return "The driver reply does not match the authenticator ABI.";
    case 5:return "The authenticator rejected its configuration file.";
    case 6:return "The authenticator could not create its local control socket.";
    case 7:return "The authenticator could not initialize cryptography.";
    case 8:return "The authenticator could not initialize its interface.";
    case 9:return "wpa_supplicant initialization failed.";
    case 10:return "The ath9kmac backend is missing from the authenticator. Rebuild the app.";
    case 11:return "The authenticator network identity or EAPOL path is invalid.";
    default:return "The process did not report a recognized cause. Check the authenticator diagnostics.";
    }
}
