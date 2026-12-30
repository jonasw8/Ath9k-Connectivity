/* Parse the app's production security policy with this build's real SME. */
#include "utils/includes.h"
#include "utils/common.h"
#include "common/defs.h"
#include "wpa_supplicant_i.h"
#include "eap_peer/eap_methods.h"
#include "../Vendor/wpa_supplicant/wpa_supplicant/config.h"
#include "../Shared/Ath9kSupplicantPolicy.h"
#include <assert.h>
#include "../Prelogin/Worker.h"

static void check_profile(const char *path,int security,int required,const char *credentials,int expected_akm)
{
    const char *policy=Ath9kSupplicantPolicy(security,required);
    assert(policy);
    FILE *file=fopen(path,"w");
    assert(file);
    fprintf(file,"country=BR\nnetwork={\nssid=\"TEST\"\nscan_ssid=1\nbgscan=\"simple:30:-67:120\"\n%s\n%s\n}\n",policy,credentials);
    assert(!fclose(file));
    struct wpa_config *config=wpa_config_read(path,NULL,true,false);
    assert(config&&config->ssid);
    const struct wpa_ssid *network=config->ssid;
    assert((network->key_mgmt&expected_akm)==expected_akm);
    if(security){
        assert(network->proto==WPA_PROTO_RSN&&network->pairwise_cipher==WPA_CIPHER_CCMP);
        assert(network->group_cipher==WPA_CIPHER_CCMP&&network->group_mgmt_cipher==WPA_CIPHER_AES_128_CMAC);
        assert(network->ieee80211w==(security==3||required?MGMT_FRAME_PROTECTION_REQUIRED:MGMT_FRAME_PROTECTION_OPTIONAL));
    }
    if(strstr(credentials,"quoted")||strstr(credentials,"71756f74656422235c76616c7565")){
        const char *literal=strstr(credentials,"quoted")?"quoted\"\\value":"quoted\"#\\value";
        if(security==1)assert(network->passphrase&&!strcmp(network->passphrase,literal));
        if(security==3)assert(network->sae_password&&!strcmp(network->sae_password,literal));
        if(security==4){
            assert(network->eap.identity_len==strlen(literal)&&!memcmp(network->eap.identity,literal,strlen(literal)));
            assert(network->eap.password_len==strlen(literal)&&!memcmp(network->eap.password,literal,strlen(literal)));
        }
    }else if(!strncmp(credentials,"psk=0",5)){
        assert(network->psk_set&&!network->passphrase&&network->psk[0]==0x01&&network->psk[31]==0xef);
    }
    wpa_config_free(config);
}

int main(int argc,char **argv)
{
    assert(os_program_init()==0&&eap_register_methods()==0);
    if(argc==6){
        // The worker reads from exactly the same inherited FD as production.
        assert(!strcmp(argv[1],"-Dath9kmac")&&!strcmp(argv[2],"-ien23")&&!strcmp(argv[3],"-c/dev/fd/0"));
        struct wpa_config *conf=wpa_config_read(argv[3]+2,NULL,false,false);
        assert(conf&&conf->ssid&&!conf->ssid->next&&!conf->ctrl_interface);
        const struct wpa_ssid *s=conf->ssid;
        assert(s->ssid_len==4&&!memcmp(s->ssid,"TEST",4));
        if(strstr(argv[4],"security=1"))assert(s->psk_set&&s->psk[0]==0xaa);
        else if(strstr(argv[4],"security=3"))assert(s->sae_password&&!strcmp(s->sae_password,"test\"#\\pass"));
        else assert(strstr(argv[4],"security=4")&&s->eap.identity_len==4&&!memcmp(s->eap.identity,"user",4));
        wpa_config_free(conf);eap_peer_unregister_methods();os_program_deinit();return 0;
    }
    assert(argc==2);
    signal(SIGPIPE,SIG_IGN);
    for(unsigned i=1;i<=6;++i){
        if(i==2)continue;
        LoginProfile p={.version=LoginVersion,.requestedPower=LoginDefaultPower,.method=i,.required=1,.country="BR",.ssid="TEST",
            .server="auth.example.org",.identity="user",.secret="test\"#\\pass"};
        if(i==1){memset(p.secret,'a',64);p.secret[64]=0;}
        pid_t child=loginSpawn(argv[0],"en23",&p);
        int status=0;
        assert(child>0&&waitpid(child,&status,0)==child&&WIFEXITED(status)&&!WEXITSTATUS(status));
    }
    puts("Prelogin: 5 private-pipe profiles parsed by the upstream configuration reader");
    check_profile(argv[1],0,0,"",WPA_KEY_MGMT_NONE);
    check_profile(argv[1],1,0,"psk=\"Test-Passphrase\"",WPA_KEY_MGMT_PSK|WPA_KEY_MGMT_FT_PSK);
    check_profile(argv[1],1,1,"psk=\"Test-Passphrase\"",WPA_KEY_MGMT_PSK|WPA_KEY_MGMT_FT_PSK);
    check_profile(argv[1],3,1,"sae_password=\"Test-Passphrase\"",WPA_KEY_MGMT_SAE|WPA_KEY_MGMT_FT_SAE);
    check_profile(argv[1],1,0,"psk=\"quoted\"\\value\"",WPA_KEY_MGMT_PSK);
    check_profile(argv[1],1,0,"psk=0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789ABCDEF",WPA_KEY_MGMT_PSK);
    check_profile(argv[1],3,1,"sae_password=\"quoted\"\\value\"",WPA_KEY_MGMT_SAE);
    check_profile(argv[1],4,1,"eap=PEAP\nidentity=\"quoted\"\\value\"\npassword=\"quoted\"\\value\"\nphase2=\"auth=MSCHAPV2\"",WPA_KEY_MGMT_IEEE8021X);
    check_profile(argv[1],3,1,"sae_password=71756f74656422235c76616c7565",WPA_KEY_MGMT_SAE);
    check_profile(argv[1],4,1,"eap=PEAP\nidentity=71756f74656422235c76616c7565\npassword=71756f74656422235c76616c7565\nphase2=\"auth=MSCHAPV2\"",WPA_KEY_MGMT_IEEE8021X);
    const char *methods[]={"TLS","PEAP","TTLS"};
    for(unsigned i=0;i<3;++i){
        char credentials[384];
        snprintf(credentials,sizeof(credentials),
                 "eap=%s\nidentity=\"test\"\nca_cert=\"test-ca.pem\"\ndomain_match=\"test.example\"\n%s",
                 methods[i],i?"password=\"test\"\nphase2=\"auth=MSCHAPV2\"":"client_cert=\"client.pem\"\nprivate_key=\"key.pem\"");
        for(int required=0;required<=1;++required)
            check_profile(argv[1],4,required,credentials,WPA_KEY_MGMT_IEEE8021X|WPA_KEY_MGMT_FT_IEEE8021X);
    }
    assert(Ath9kGroupRoute(1,1,0,0)==1&&Ath9kGroupRoute(1,0,1,1)==0);
    assert(Ath9kGroupRoute(1,1,1,0)<0&&Ath9kGroupRoute(1,1,0,1)<0);
    assert(Ath9kGroupRoute(3,1,0,0)<0&&Ath9kGroupRoute(4,1,0,0)<0);
    assert(!Ath9kSupplicantPolicy(0,1)&&!Ath9kSupplicantPolicy(2,0));
    remove(argv[1]);eap_peer_unregister_methods();os_program_deinit();
    puts("16 app profiles parsed by wpa_supplicant: open, PSK, SAE, TLS, PEAP, TTLS; FT AKMs, CCMP and required/optional PMF verified");
    return 0;
}
