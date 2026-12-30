#pragma once
#include "Profile.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <unistd.h>
#include <sys/wait.h>

// The worker has neither a control socket nor a persistent configuration.
// Send the complete profile to stdin. In particular, never pass a PSK
// or an EAP identity through argv, the environment or launchd.
static inline pid_t loginSpawn(const char *binary,const char *interface,const LoginProfile *p){
    if(!interface||strncmp(interface,"en",2)||!interface[2]||strlen(interface)>15||
       strspn(interface+2,"0123456789")!=strlen(interface+2))return -1;
    char config[LoginConfigBytes],params[120],device[20];
    const int length=loginConfig(p,config,sizeof(config));
    pid_t child=-1;
    int fds[2];
    if(length<=0||pipe(fds)!=0)goto done;
    if(fds[0]<3||fds[1]<3)goto close_pipe;
    snprintf(device,sizeof(device),"-i%s",interface);
    snprintf(params,sizeof(params),"-pht40=%u,hwccmp=0,rxccmp=0,powersave=0,power=%u,security=%u",
        (unsigned)p->wide,(unsigned)p->requestedPower,loginSecurity(p));
    char *args[]={(char *)binary,"-Dath9kmac",device,"-c/dev/fd/0",params,"-q",NULL};
    char *env[]={"PATH=/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL=C",NULL};
    posix_spawn_file_actions_t actions;
    if(posix_spawn_file_actions_init(&actions))goto close_pipe;
    if(!posix_spawn_file_actions_adddup2(&actions,fds[0],STDIN_FILENO)&&
       !posix_spawn_file_actions_addclose(&actions,fds[0])&&
       !posix_spawn_file_actions_addclose(&actions,fds[1])&&
       !posix_spawn_file_actions_addopen(&actions,STDOUT_FILENO,"/dev/null",O_WRONLY,0)&&
       !posix_spawn_file_actions_addopen(&actions,STDERR_FILENO,"/dev/null",O_WRONLY,0)){
        if(posix_spawn(&child,binary,&actions,NULL,args,env))child=-1;
    }
    posix_spawn_file_actions_destroy(&actions);
    close(fds[0]);fds[0]=-1;
    if(child>0){
        // Smaller than the default pipe capacity. Never block the handoff.
        size_t sent=0;
        if(fcntl(fds[1],F_SETFL,O_NONBLOCK)>=0){
            while(sent<(size_t)length){
                const ssize_t n=write(fds[1],config+sent,(size_t)length-sent);
                if(n<0&&errno==EINTR)continue;
                if(n<=0)break;
                sent+=(size_t)n;
            }
        }
        if(sent!=(size_t)length){
            kill(child,SIGKILL);
            while(waitpid(child,NULL,0)<0&&errno==EINTR){}
            child=-1;
        }
    }
close_pipe:
    if(fds[0]>=0)close(fds[0]);
    close(fds[1]);
done:
    {volatile char *v=config;for(size_t i=0;i<sizeof(config);++i)v[i]=0;}
    return child;
}
static inline void loginStop(pid_t *child){
    if(*child<=0)return;
    const pid_t worker=*child;
    *child=-1;
    kill(worker,SIGTERM);
    for(unsigned i=0;i<30;++i){
        const pid_t state=waitpid(worker,NULL,WNOHANG);
        if(state==worker||(state<0&&errno==ECHILD))return;
        usleep(100000);
    }
    kill(worker,SIGKILL);
    while(waitpid(worker,NULL,0)<0&&errno==EINTR){}
}
