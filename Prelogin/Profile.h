/* Minimal, closed profile format for the pre-login worker.
 * Regenerate options from validated fields after every Keychain read. */
#pragma once
#include "../Shared/Ath9kSupplicantPolicy.h"
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#define ATH_LOGIN_LABEL "br.com.jonasw8.ath9k.prelogin"
#define ATH_LOGIN_DIR "/Library/PrivilegedHelperTools/" ATH_LOGIN_LABEL
enum { LoginPSK=1, LoginSAE=3, LoginPEAP=4, LoginTTLS=5, LoginTLS=6, LoginConfigBytes=3072 };
typedef struct {
    uint8_t version,method,wide,required;
    char country[3],ssid[33],identity[129],server[254],secret[129];
    // Append only. The v1 prefix is stored verbatim in System.keychain.
    uint8_t requestedPower;
} LoginProfile;

enum { LoginVersion=2, LoginDefaultPower=40, LoginAutomaticPower=63 };
static inline bool loginPowerValid(unsigned power){
    return power==LoginAutomaticPower||(power>=2&&power<=40&&!(power&1));
}
static inline bool loginParsePower(const char *s,uint8_t *power){
    if(!s||!power)return false;
    if(!*s){*power=LoginDefaultPower;return true;}
    if(!strcmp(s,"auto")){*power=LoginAutomaticPower;return true;}
    if(s[0]<'1'||s[0]>'9')return false;
    unsigned dbm=(unsigned)(s[0]-'0');
    if(s[1]){
        if(s[1]<'0'||s[1]>'9'||s[2])return false;
        dbm=dbm*10+(unsigned)(s[1]-'0');
    }
    if(dbm>20)return false;
    *power=(uint8_t)(2*dbm);
    return true;
}

static inline unsigned loginSecurity(const LoginProfile *p){
    return p->method>=LoginPEAP?4U:p->method;
}
static inline bool loginText(const char *s,size_t capacity){
    for(size_t i=0;i<capacity;++i){
        if(!s[i])return true;
        if((unsigned char)s[i]<32||s[i]==127)return false;
    }
    return false;
}
static inline void loginHex(char *dst,const void *src,size_t length){
    const uint8_t *bytes=src;
    const char alphabet[]="0123456789abcdef";
    for(size_t i=0;i<length;++i){*dst++=alphabet[bytes[i]>>4];*dst++=alphabet[bytes[i]&15];}
    *dst=0;
}
static inline bool loginDNS(const char *s){
    unsigned label=0;
    bool dot=false;
    for(size_t i=0;s[i];++i){
        const char c=s[i];
        if(c=='.'){
            if(!label||s[i-1]=='-')return false;
            dot=true;label=0;continue;
        }
        if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||(c=='-'&&label)))return false;
        if(++label>63)return false;
    }
    return dot&&label&&s[strlen(s)-1]!='-';
}
static inline bool loginValid(const LoginProfile *p){
    if(p->version!=LoginVersion||!loginPowerValid(p->requestedPower)||p->wide>1||p->required>1||p->country[2]||
       p->country[0]<'A'||p->country[0]>'Z'||p->country[1]<'A'||p->country[1]>'Z'||
       !p->ssid[0]||!loginText(p->ssid,sizeof(p->ssid))||!loginText(p->secret,sizeof(p->secret)))return false;
    if(p->method==LoginPSK)return strlen(p->secret)==64&&strspn(p->secret,"0123456789abcdef")==64;
    if(p->method==LoginSAE)return p->required&&p->secret[0]&&strlen(p->secret)<=63;
    if(p->method<LoginPEAP||p->method>LoginTLS)return false;
    return p->identity[0]&&loginText(p->identity,sizeof(p->identity))&&
        loginText(p->server,sizeof(p->server))&&loginDNS(p->server)&&(p->secret[0]||p->method==LoginTLS);
}
// Migrate only in memory. Never rewrite an existing record on read.
static inline bool loginDecode(LoginProfile *p,const void *data,size_t length){
    if(!p||!data||!length)return false;
    const uint8_t version=*(const uint8_t *)data;
    if(version==1&&length==offsetof(LoginProfile,requestedPower)){
        memcpy(p,data,length);
        p->version=LoginVersion;
        p->requestedPower=LoginDefaultPower;
    }else if(version==LoginVersion&&length==sizeof(*p)){
        memcpy(p,data,length);
    }else return false;
    return loginValid(p);
}
static inline int loginConfig(const LoginProfile *p,char *out,size_t cap){
    if(!loginValid(p))return -1;
    const char *policy=Ath9kSupplicantPolicy((int)loginSecurity(p),p->required);
    if(!policy)return -1;
    char ssid[65],identity[257],secret[257],credentials[1550];
    loginHex(ssid,p->ssid,strlen(p->ssid));
    loginHex(secret,p->secret,strlen(p->secret));
    int n;
    if(p->method==LoginPSK)n=snprintf(credentials,sizeof(credentials),"psk=%s",p->secret);
    else if(p->method==LoginSAE)n=snprintf(credentials,sizeof(credentials),"sae_password=%s",secret);
    else{
        loginHex(identity,p->identity,strlen(p->identity));
        const char *method=p->method==LoginTLS?"TLS":p->method==LoginTTLS?"TTLS":"PEAP";
        n=snprintf(credentials,sizeof(credentials),
            "eap=%s\nidentity=%s\nca_cert=\"" ATH_LOGIN_DIR "/ca.pem\"\ndomain_match=\"%s\"\n%s%s%s",
            method,identity,p->server,p->method==LoginTLS?
            "client_cert=\"" ATH_LOGIN_DIR "/client.pem\"\nprivate_key=\"" ATH_LOGIN_DIR "/key.pem\"":
            "phase2=\"auth=MSCHAPV2\"",!secret[0]?"":p->method==LoginTLS?"\nprivate_key_passwd=":"\npassword=",secret);
    }
    const int result=n<0||(size_t)n>=sizeof(credentials)?-1:
        snprintf(out,cap,"country=%s\nnetwork={\nssid=%s\nscan_ssid=0\n%s\n%s\n}\n",p->country,ssid,policy,credentials);
    volatile char *v=secret;
    for(size_t i=0;i<sizeof(secret);++i)v[i]=0;
    v=credentials;for(size_t i=0;i<sizeof(credentials);++i)v[i]=0;
    return result>0&&(size_t)result<cap?result:-1;
}
