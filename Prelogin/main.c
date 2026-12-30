/* System LaunchDaemon. The GUI and this service never share a user keychain.
 * This binary provisions and reads its own System.keychain record. */
#include "Worker.h"
#include "../Tools/Ath9kControlClient.h"
#include <Security/Security.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <readpassphrase.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <syslog.h>
#include <time.h>

#define WORKER ATH_LOGIN_DIR "/ath9k-supplicant"
#define ACTIVE "/private/var/run/" ATH_LOGIN_LABEL ".active"
#define RESULT "/private/var/run/" ATH_LOGIN_LABEL ".status"
static volatile sig_atomic_t stopping;
static void requestStop(int sig){(void)sig;stopping=1;}

enum Operation {Load,Save,Remove};
static OSStatus record(enum Operation op,LoginProfile *profile){
    static const char service[]=ATH_LOGIN_LABEL,account[]="system-profile-v1";
    SecKeychainRef chain=NULL;
    SecKeychainItemRef item=NULL;
    void *data=NULL;
    UInt32 length=0;
    OSStatus rc=SecKeychainOpen("/Library/Keychains/System.keychain",&chain);
    if(rc!=errSecSuccess)return rc;
    rc=SecKeychainFindGenericPassword(chain,sizeof(service)-1,service,sizeof(account)-1,account,
        op==Load?&length:NULL,op==Load?&data:NULL,&item);
    if(op==Save&&rc==errSecItemNotFound)
        rc=SecKeychainAddGenericPassword(chain,sizeof(service)-1,service,sizeof(account)-1,account,
            sizeof(*profile),profile,NULL);
    else if(op==Remove&&rc==errSecItemNotFound)rc=errSecSuccess;
    else if(rc==errSecSuccess){
        if(op==Remove)rc=SecKeychainItemDelete(item);
        else if(op==Save)rc=SecKeychainItemModifyAttributesAndData(item,NULL,sizeof(*profile),profile);
        else if(!loginDecode(profile,data,length))rc=errSecDecode;
    }
    if(data){Ath9kWipe(data,length);SecKeychainItemFreeContent(NULL,data);}
    if(item)CFRelease(item);
    CFRelease(chain);
    return rc;
}
static bool protectedFile(const char *path){
    struct stat st;
    return !lstat(path,&st)&&S_ISREG(st.st_mode)&&st.st_uid==0&&!(st.st_mode&0077)&&st.st_nlink==1;
}
static bool material(const LoginProfile *p){
    if(p->method<LoginPEAP)return true;
    if(!protectedFile(ATH_LOGIN_DIR "/ca.pem"))return false;
    return p->method!=LoginTLS||(protectedFile(ATH_LOGIN_DIR "/key.pem")&&protectedFile(ATH_LOGIN_DIR "/client.pem"));
}
static bool field(const char *prompt,char *dest,size_t cap,bool secret){
    char buffer[1024]={0};
    bool ok=readpassphrase(prompt,buffer,sizeof(buffer),RPP_REQUIRE_TTY|(secret?RPP_ECHO_OFF:RPP_ECHO_ON))!=NULL;
    if(ok&&(ok=strlen(buffer)<cap))memcpy(dest,buffer,strlen(buffer)+1);
    Ath9kWipe(buffer,sizeof(buffer));return ok;
}
static bool configure(LoginProfile *p){
    char mode[12],option[2],power[8];
    p->version=LoginVersion;
    if(!field("País de operação (ex. BR): ",p->country,sizeof(p->country),false)||
       !field("SSID (até 32 bytes): ",p->ssid,sizeof(p->ssid),false)||
       !field("Método [wpa2/sae/peap/ttls/tls]: ",mode,sizeof(mode),false))return false;
    if(!strcmp(mode,"wpa2"))p->method=LoginPSK;
    else if(!strcmp(mode,"sae"))p->method=LoginSAE;
    else if(!strcmp(mode,"peap"))p->method=LoginPEAP;
    else if(!strcmp(mode,"ttls"))p->method=LoginTTLS;
    else if(!strcmp(mode,"tls"))p->method=LoginTLS;
    else return false;
    if(!material(p)){fputs("Certificados ausentes ou permissões inválidas.\n",stderr);return false;}
    if(!field("Permitir HT40 onde disponível? [s/N] ",option,sizeof(option),false))return false;
    p->wide=option[0]=='s'||option[0]=='S';
    if(!field("Limite de potência em dBm [1 a 20, auto ou Enter para 20] ",power,sizeof(power),false)||
       !loginParsePower(power,&p->requestedPower))return false;
    if(p->method==LoginSAE)p->required=1;
    else{
        if(!field("Exigir PMF? [s/N] ",option,sizeof(option),false))return false;
        p->required=option[0]=='s'||option[0]=='S';
    }
    if(p->method>=LoginPEAP&&
       (!field("Identidade EAP: ",p->identity,sizeof(p->identity),false)||
        !field("Nome DNS exato do servidor EAP: ",p->server,sizeof(p->server),false)))return false;
    if(!field(p->method==LoginTLS?"Senha da chave (vazia se não houver): ":"Senha: ",
        p->secret,sizeof(p->secret),true))return false;
    if(p->method==LoginPSK){
        uint8_t pmk[32]={0};
        const int ok=Ath9kDerivePMK((const uint8_t *)p->ssid,strlen(p->ssid),p->secret,strlen(p->secret),pmk);
        Ath9kWipe(p->secret,sizeof(p->secret));
        if(ok)loginHex(p->secret,pmk,sizeof(pmk));
        Ath9kWipe(pmk,sizeof(pmk));
        if(!ok)return false;
    }
    return loginValid(p);
}

static bool loginWindow(void){
    struct stat st;
    if(stopping||stat("/dev/console",&st)||st.st_uid!=0)return false;
    uid_t uid=0;
    CFStringRef user=SCDynamicStoreCopyConsoleUser(NULL,&uid,NULL);
    const bool freeConsole=!user||(uid==0&&CFEqual(user,CFSTR("loginwindow")));
    if(user)CFRelease(user);
    return freeConsole;
}
static bool hasAddress(const char *name){
    struct ifaddrs *list=NULL;
    if(getifaddrs(&list))return false;
    bool found=false;
    for(struct ifaddrs *a=list;a;a=a->ifa_next){
        if(!a->ifa_addr||a->ifa_addr->sa_family!=AF_INET||strcmp(name,a->ifa_name))continue;
        uint32_t ip=ntohl(((struct sockaddr_in *)a->ifa_addr)->sin_addr.s_addr);
        if(ip&&(ip>>16)!=0xa9fe){found=true;break;}
    }
    freeifaddrs(list);return found;
}
static void mark(const char *state){
    int mib[]={CTL_KERN,KERN_BOOTTIME};
    struct timeval boot;
    size_t len=sizeof(boot);
    if(sysctl(mib,2,&boot,&len,NULL,0))return;
    int fd=open(RESULT,O_NOFOLLOW|O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC,0600);
    if(fd<0)return;
    dprintf(fd,"boot=%lld time=%lld state=%s\n",(long long)boot.tv_sec,(long long)time(NULL),state);
    close(fd);
}
// A non-secret, root-owned marker keeps the menu app from treating the
// short handoff as its own completed connection. Never export the SSID.
static void active(bool value){
    if(!value){unlink(ACTIVE);return;}
    int fd=open(ACTIVE,O_CREAT|O_WRONLY|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd>=0)close(fd);
}
static void serve(void){
    pid_t worker=-1;
    unsigned cooldown=0,offline=0;
    bool inWindow=false,verified=false;
    LoginProfile p={0};
    active(false);
    while(!stopping){
        if(!loginWindow()){
            loginStop(&worker);
            if(inWindow)active(false);
            cooldown=offline=0;inWindow=verified=false;
            if(!stopping)sleep(2);
            continue;
        }
        if(!inWindow){mark("waiting");inWindow=true;}
        if(worker>0){
            pid_t result=waitpid(worker,NULL,WNOHANG);
            if(result==worker||(result<0&&errno==ECHILD)){
                worker=-1;active(false);cooldown=15;offline=0;verified=false;mark("worker-ended");
            }
        }
        if(cooldown){--cooldown;sleep(1);continue;}
        Ath9kClient client={0};
        Ath9kControlRequest q;
        Ath9kControlReply reply={0};
        Ath9kRequestInit(&q);
        const bool ready=Ath9kClientOpen(&client)==KERN_SUCCESS&&client.interfaceName[0]&&
            Ath9kClientCall(&client,Ath9kGetStatus,&q,&reply)==KERN_SUCCESS&&reply.pmOn&&
            (reply.capabilities&Ath9kCapExternalSecurity)&&!Ath9kClientRequiresPowerCycle(&client,&reply);
        char interface[sizeof(client.interfaceName)];
        memcpy(interface,client.interfaceName,sizeof(interface));interface[sizeof(interface)-1]=0;
        Ath9kClientClose(&client);
        if(!loginWindow())continue;
        if(worker>0){
            if(ready&&reply.linkUp&&reply.secure&&hasAddress(interface)){
                if(!verified){mark("linked-ipv4");verified=true;}
                offline=0;
            }else if(++offline>=120){
                loginStop(&worker);active(false);mark("auth-timeout");offline=0;cooldown=30;verified=false;
            }
        }else if(ready&&!reply.linkUp&&!reply.scanning&&reply.phase!=Ath9kSleeping){
            const OSStatus rc=record(Load,&p);
            if(rc==errSecSuccess&&loginValid(&p)&&material(&p)&&protectedFile(WORKER)&&loginWindow()){
                active(true);
                worker=loginSpawn(WORKER,interface,&p);
            }
            Ath9kWipe(&p,sizeof(p));
            if(worker<=0){
                active(false);
                syslog(LOG_NOTICE,"Prelogin unavailable (Keychain status %d)",(int)rc);
                mark(rc==errSecSuccess?"launch-failed":"keychain-unavailable");cooldown=30;
            }else mark("authenticating");
        }
        // Relinquish the external SME as soon as the console changes hands.
        for(int i=0;i<4&&!stopping&&loginWindow();++i)usleep(250000);
    }
    loginStop(&worker);
    active(false);
}
int main(int argc,char **argv){
    if(geteuid()!=0||argc!=2)return 64;
    umask(077);
    const struct rlimit noCore={0,0};
    if(setrlimit(RLIMIT_CORE,&noCore))return 1;
    if(!strcmp(argv[1],"--run")){
        if(SecKeychainSetUserInteractionAllowed(false)!=errSecSuccess)return 1;
        signal(SIGTERM,requestStop);signal(SIGINT,requestStop);signal(SIGPIPE,SIG_IGN);
        serve();return 0;
    }
    LoginProfile p={0};
    OSStatus rc=errSecParam;
    if(!strcmp(argv[1],"--configure")){
        if(configure(&p))rc=record(Save,&p);
        else fputs("Perfil inválido ou cancelado. Nenhum dado salvo.\n",stderr);
    }else if(!strcmp(argv[1],"--forget"))rc=record(Remove,&p);
    else if(!strcmp(argv[1],"--check")){
        if(SecKeychainSetUserInteractionAllowed(false)!=errSecSuccess)return 1;
        rc=record(Load,&p);
        if(rc==errSecSuccess&&(!loginValid(&p)||!material(&p)))rc=errSecDecode;
    }
    Ath9kWipe(&p,sizeof(p));
    if(rc)fprintf(stderr,"Operação do perfil falhou (%d).\n",(int)rc);
    return rc?1:0;
}
