#import <Foundation/Foundation.h>
#import "../Bridge/Ath9kModel.h"
#import <unistd.h>
static void usage(void){fprintf(stderr,
    "Uso: ath9kctl status | networks | disconnect | forget | cancel-scan\n"
    "     ath9kctl scan [--country BR] [--wait] [--passive] [--ssid NOME]\n"
    "     ath9kctl connect --ssid NOME --bssid XX:XX:XX:XX:XX:XX --channel 1\n"
    "          --country BR (--open | --wpa2) [--legacy] [--power-save] [--amsdu] [--keychain]\n"
    "A senha é lida de forma oculta; nunca passe a senha como argumento.\n");}
static int emit(Ath9kClient *client,const Ath9kControlReply *reply){
    NSMutableDictionary *snapshot=[Ath9kReplyDictionary(reply) mutableCopy];
    Ath9kChannelPlan plan;
    if((reply->capabilities&Ath9kCap5GHz)&&Ath9kClientReadChannelPlan(client,&plan)==KERN_SUCCESS){
        snapshot[@"rxChannelMask64"]=@(plan.rxMask);
        snapshot[@"txChannelMask64"]=@(plan.txMask);
        snapshot[@"channelBandCapabilities"]=@(plan.bandCapabilities);
    }
    NSError *error=nil;NSData *json=[NSJSONSerialization dataWithJSONObject:snapshot
        options:NSJSONWritingPrettyPrinted|NSJSONWritingSortedKeys error:&error];
    if(!json){fprintf(stderr,"Falha ao gerar resposta JSON.\n");return 1;}
    fwrite(json.bytes,1,json.length,stdout);fputc('\n',stdout);return 0;
}
int main(int argc,const char *argv[]){@autoreleasepool{
    if(argc<2){usage();return 2;}NSString *command=[NSString stringWithUTF8String:argv[1]];NSMutableDictionary *opts=[NSMutableDictionary dictionary];
    NSSet *switches=[NSSet setWithArray:@[@"--wait",@"--passive",@"--open",@"--wpa2",@"--legacy",@"--power-save",@"--amsdu",@"--keychain"]];
    NSSet *values=[NSSet setWithArray:@[@"--country",@"--ssid",@"--bssid",@"--channel"]];
    for(int i=2;i<argc;++i){NSString *key=[NSString stringWithUTF8String:argv[i]];if(opts[key]){usage();return 2;}
        if([switches containsObject:key])opts[key]=@YES;
        else if([values containsObject:key]&&i+1<argc)opts[key]=[NSString stringWithUTF8String:argv[++i]];else{usage();return 2;}}
    Ath9kClient client={0};kern_return_t kr=Ath9kClientOpen(&client);
    if(kr!=KERN_SUCCESS){fprintf(stderr,"%s\n",Ath9kControlError(kr).localizedDescription.UTF8String);return 1;}
    Ath9kControlRequest q;Ath9kRequestInit(&q);Ath9kControlReply *reply=calloc(1,sizeof(*reply));
    if(!reply){Ath9kClientClose(&client);return 1;}
    uint32_t selector=Ath9kGetStatus;BOOL wait=NO;NSMutableData *password=nil;NSData *ssid=nil;BOOL remember=NO;
    if([command isEqual:@"status"]||[command isEqual:@"networks"])selector=Ath9kGetStatus;
    else if([command isEqual:@"disconnect"])selector=Ath9kDisconnect;
    else if([command isEqual:@"forget"]){selector=Ath9kForget;
        kr=Ath9kClientCall(&client,Ath9kGetStatus,&q,reply);if(kr!=KERN_SUCCESS)goto done;
        ssid=[NSData dataWithBytes:reply->ssid length:reply->ssidLength];}
    else if([command isEqual:@"cancel-scan"])selector=Ath9kCancelScan;
    else if([command isEqual:@"scan"]){
        selector=Ath9kScan;wait=[opts[@"--wait"] boolValue];NSString *country=[opts[@"--country"] uppercaseString];
        kr=Ath9kClientCall(&client,Ath9kGetStatus,&q,reply);if(kr!=KERN_SUCCESS)goto done;
        if(country){if([country lengthOfBytesUsingEncoding:NSASCIIStringEncoding]!=2){kr=kIOReturnBadArgument;goto done;}
            // The current country needs no policy change while linked.
            if(memcmp(reply->country,country.UTF8String,2)){
                memcpy(q.country,country.UTF8String,2);kr=Ath9kClientCall(&client,Ath9kSetCountry,&q,reply);
                if(kr!=KERN_SUCCESS)goto done;
            }}
        Ath9kRequestInit(&q);
        q.flags=![opts[@"--passive"] boolValue]&&(reply->capabilities&Ath9kCapActiveScan)?Ath9kScanActive:0;
        if(reply->capabilities&Ath9kCap5GHz)q.flags|=Ath9kScanInclude5GHz;
        if(opts[@"--ssid"]){NSData *name=[opts[@"--ssid"] dataUsingEncoding:NSUTF8StringEncoding];
            if(!(q.flags&Ath9kScanActive)||!name.length||name.length>32){kr=kIOReturnBadArgument;goto done;}
            q.ssidLength=(uint32_t)name.length;memcpy(q.ssid,name.bytes,name.length);}
    }else if([command isEqual:@"connect"]){
        selector=Ath9kConnect;ssid=[opts[@"--ssid"] dataUsingEncoding:NSUTF8StringEncoding];
        NSString *country=[opts[@"--country"] uppercaseString];
        NSString *channel=opts[@"--channel"];
        const NSInteger number=channel.integerValue;
        BOOL open=[opts[@"--open"] boolValue],secure=[opts[@"--wpa2"] boolValue];
        if(!ssid.length||ssid.length>32||open==secure||[country lengthOfBytesUsingEncoding:NSASCIIStringEncoding]!=2||
            ([opts[@"--amsdu"] boolValue]&&[opts[@"--legacy"] boolValue])||
            !channel.length||[channel rangeOfCharacterFromSet:NSCharacterSet.decimalDigitCharacterSet.invertedSet].location!=NSNotFound||
            number<1||number>165||!Ath9kChannelBit((unsigned)number)||
            !Ath9kParseBSSID([opts[@"--bssid"] UTF8String],q.bssid)){kr=kIOReturnBadArgument;goto done;}
        Ath9kControlRequest probe;Ath9kRequestInit(&probe);
        kr=Ath9kClientCall(&client,Ath9kGetStatus,&probe,reply);
        if(kr!=KERN_SUCCESS)goto done;
        uint32_t capabilities=reply->capabilities;
        if(number>Ath9kChannels2GHz&&!(capabilities&Ath9kCap5GHz)){kr=kIOReturnUnsupported;goto done;}
        if(capabilities&Ath9kCap5GHz){
            Ath9kChannelPlan plan;
            kr=Ath9kClientReadChannelPlan(&client,&plan);
            if(kr!=KERN_SUCCESS)goto done;
            const unsigned bandHT=number>Ath9kChannels2GHz?Ath9kBand5GHzHT20:Ath9kBand2GHzHT20;
            if(!(plan.bandCapabilities&bandHT))capabilities&=~(Ath9kCapHT20|Ath9kCapTXAMSDU);
        }
        if([opts[@"--legacy"] boolValue])capabilities&=~Ath9kCapHT20;
        const BOOL powerSave=[opts[@"--power-save"] boolValue],amsdu=[opts[@"--amsdu"] boolValue];
        const unsigned needed=(powerSave?Ath9kCapPowerSave:0)|(amsdu?Ath9kCapTXAMSDU:0);
        if((capabilities&needed)!=needed){kr=kIOReturnUnsupported;goto done;}
        q.ssidLength=(uint32_t)ssid.length;memcpy(q.ssid,ssid.bytes,ssid.length);memcpy(q.country,country.UTF8String,2);
        q.channel=(uint32_t)number;q.flags=Ath9kNativeConnectFlags(capabilities,powerSave,amsdu);
        q.powerLimitTwiceDb=40;q.security=secure?Ath9kWPA2PSK:Ath9kOpen;
        if(secure){NSError *error=nil;remember=[opts[@"--keychain"] boolValue];
            if(remember)password=[Ath9kKeychainRead(ssid,&error) mutableCopy];
            if(error){fprintf(stderr,"%s\n",error.localizedDescription.UTF8String);kr=kIOReturnError;goto done;}
            if(!password.length){char *text=getpass("Senha WPA2 (não será exibida): ");
                if(text){size_t n=strlen(text);password=[NSMutableData dataWithBytes:text length:n];Ath9kWipe(text,n);}}
            if(!Ath9kDerivePMK(q.ssid,q.ssidLength,password.bytes,password.length,q.pmk)){kr=kIOReturnBadArgument;goto done;}}
    }else{usage();kr=kIOReturnBadArgument;goto done;}
    kr=Ath9kClientCall(&client,selector,&q,reply);Ath9kWipe(&q,sizeof(q));
    if(kr==KERN_SUCCESS&&wait){
        uint32_t serial=reply->scanSerial;NSDate *deadline=[NSDate dateWithTimeIntervalSinceNow:120];
        while([deadline timeIntervalSinceNow]>0){usleep(200000);Ath9kRequestInit(&q);
            kr=Ath9kClientCall(&client,Ath9kGetStatus,&q,reply);
            if(kr!=KERN_SUCCESS||reply->scanSerial!=serial||reply->phase==Ath9kRadioError)break;}
        if(kr==KERN_SUCCESS&&reply->scanSerial==serial&&reply->phase!=Ath9kRadioError)kr=kIOReturnTimeout;
    }
    if(kr==KERN_SUCCESS&&selector==Ath9kConnect&&remember&&password.length){
        // Store only after the protected controlled port actually opens.
        NSDate *deadline=[NSDate dateWithTimeIntervalSinceNow:65];
        while([deadline timeIntervalSinceNow]>0){usleep(200000);Ath9kRequestInit(&q);kr=Ath9kClientCall(&client,Ath9kGetStatus,&q,reply);
            if(kr!=KERN_SUCCESS||reply->linkUp||reply->phase==Ath9kRadioError)break;}
        if(kr==KERN_SUCCESS&&reply->linkUp){NSError *error=nil;
            if(!Ath9kKeychainSave(ssid,password,&error)){fprintf(stderr,"%s\n",error.localizedDescription.UTF8String);kr=kIOReturnError;}}
        else if(kr==KERN_SUCCESS)kr=kIOReturnTimeout;
    }
    if(kr==KERN_SUCCESS&&selector==Ath9kForget&&ssid.length){NSError *error=nil;
        if(!Ath9kKeychainDelete(ssid,&error)){fprintf(stderr,"%s\n",error.localizedDescription.UTF8String);kr=kIOReturnError;}}
 done:
    Ath9kWipe(&q,sizeof(q));if(password.length)Ath9kWipe(password.mutableBytes,password.length);
    int result=0;
    if(kr!=KERN_SUCCESS){fprintf(stderr,"%s\n",Ath9kControlError(kr).localizedDescription.UTF8String);result=1;}
    else{result=emit(&client,reply);if(reply->phase==Ath9kRadioError)result=1;}
    free(reply);Ath9kClientClose(&client);return result;
}}
