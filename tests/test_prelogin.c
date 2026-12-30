#include "../Prelogin/Worker.h"
#include <assert.h>
int main(int argc,char **argv){
    if(argc>1){
        assert(argc==6&&!strcmp(argv[1],"-Dath9kmac")&&!strcmp(argv[2],"-ien3"));
        assert(!strcmp(argv[3],"-c/dev/fd/0")&&strstr(argv[4],"security=3"));
        assert(strstr(argv[4],strstr(argv[4],"ht40=1")?",power=63,":",power=20,"));
        char input[LoginConfigBytes]={0};
        assert(fread(input,1,sizeof(input),stdin)>0);
        assert(strstr(input,"sae_password=23225c65")&&!strstr(input,"ctrl_interface"));
        if(strstr(argv[4],"ht40=1"))sleep(30);
        return 0;
    }
    signal(SIGPIPE,SIG_IGN);
    LoginProfile p={.version=1,.country="BR",.required=1,.method=LoginSAE,.ssid="t#st",.secret="#\"\\e"};
    char conf[LoginConfigBytes];
    const size_t oldSize=offsetof(LoginProfile,requestedPower);
    assert(oldSize==552&&sizeof(p)==553);
    LoginProfile old=p;
    assert(!loginDecode(&p,&old,oldSize-1)&&!loginDecode(&p,&old,sizeof(old)));
    assert(loginDecode(&p,&old,oldSize)&&p.requestedPower==40&&p.version==LoginVersion);
    assert(!strcmp(p.ssid,old.ssid)&&!strcmp(p.secret,old.secret));
    assert(!loginDecode(&old,&p,oldSize));
    assert(loginDecode(&old,&p,sizeof(p))&&old.requestedPower==40);
    uint8_t level=0;
    for(unsigned i=1;i<=20;++i){
        char dbm[4];snprintf(dbm,sizeof(dbm),"%u",i);
        assert(loginParsePower(dbm,&level)&&level==2*i&&loginPowerValid(level));
    }
    const char *bad[]={"0","21","-1","01","1d","003","63","auto ","10.5"," 1","2 "};
    for(size_t i=0;i<sizeof(bad)/sizeof(*bad);++i)assert(!loginParsePower(bad[i],&level));
    assert(loginParsePower("",&level)&&level==40);
    assert(loginParsePower("auto",&level)&&level==63);
    for(unsigned i=0;i<=255;++i){
        p.requestedPower=(uint8_t)i;
        assert(loginDecode(&old,&p,sizeof(p))==(i==63||(i>=2&&i<=40&&i%2==0)));
    }
    assert(loginParsePower("10",&p.requestedPower));
    assert(loginConfig(&p,conf,sizeof(conf))>0&&!strstr(conf,p.secret));
    assert(loginConfig(&p,conf,24)<0);
    assert(loginSpawn(argv[0],"en1 -x",&p)<0);
    pid_t child=loginSpawn(argv[0],"en3",&p);
    int status=0;
    assert(child>0&&waitpid(child,&status,0)==child&&WIFEXITED(status)&&!WEXITSTATUS(status));
    p.wide=1;assert(loginParsePower("auto",&p.requestedPower));
    child=loginSpawn(argv[0],"en3",&p);
    assert(child>0);
    usleep(100000);
    loginStop(&child);
    assert(child<0&&waitpid(-1,NULL,WNOHANG)==-1&&errno==ECHILD);
    p.required=0;assert(!loginValid(&p));p.required=1;
    p.method=LoginPSK;assert(!loginValid(&p));
    memset(p.secret,'b',64);p.secret[64]=0;assert(loginValid(&p));
    p.country[1]='\n';assert(!loginValid(&p));p.country[1]='R';
    p.method=LoginPEAP;strcpy(p.identity,"user");strcpy(p.server,"corp.invalid");
    assert(loginConfig(&p,conf,sizeof(conf))>0&&strstr(conf,"domain_match=\"corp.invalid\""));
    strcpy(p.server,"corp.invalid;test");assert(!loginValid(&p));
    strcpy(p.server,"bad\npath");assert(!loginValid(&p));
    memset(p.server,'x',sizeof(p.server));assert(!loginValid(&p));
    puts("Prelogin: v1 migration, v2 manual/automatic power, profile validation, private pipe, worker termination and handoff passed");
}
