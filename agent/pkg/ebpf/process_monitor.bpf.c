//go:build ignore

#include "common.h"
struct fork_ctx { __u64 pad;char parent[16];int ppid;char child[16];int pid; };
SEC("tracepoint/sched/sched_process_fork")
int on_fork(struct fork_ctx *ctx){
    struct sample *s=fresh(); if(!s) return 0;
    KIND(s,"fork");s->arg=ctx->pid;return output(ctx,s);
}
SEC("tracepoint/sched/sched_process_exec")
int on_exec(void *ctx){
    struct sample *s=fresh(); if(!s) return 0;
    KIND(s,"exec");return output(ctx,s);
}
SEC("tracepoint/sched/sched_process_exit")
int on_exit(void *ctx){
    struct sample *s=fresh(); if(!s) return 0;
    KIND(s,"exit");return output(ctx,s);
}
/* This is a capability check, not proof of grant. */
SEC("kprobe/cap_capable")
int BPF_KPROBE(cap_check, void *cred, void *ns, int cap){
    if(skip_hot()) return 0;
    struct sample *s=fresh(); if(!s) return 0;
    KIND(s,"capability"); s->arg=cap;return output(ctx,s);
}
static __always_inline int process_event(struct enter *c,struct sample *s){
    unsigned long *a=c->a;
    switch(c->id){
    case __NR_execve: case __NR_execveat: {
        int at=c->id==__NR_execveat;
        KIND(s,"execve");PATH(s,at?a[1]:a[0]);
        /* Store only a recognized kubectl verb. No arbitrary argv values. */
        const char **args=(void *)(at?a[2]:a[1]); const char *v=0; char word[6]={};
        bpf_probe_read_user(&v,sizeof(v),args+1);bpf_probe_read_user_str(word,sizeof(word),v);
        if(word[0]=='e' && word[1]=='x' && word[2]=='e' && word[3]=='c' && !word[4]) __builtin_memcpy(s->verb,"exec",5);
        if(word[0]=='c' && word[1]=='p' && !word[2]) __builtin_memcpy(s->verb,"cp",3);
        break; }
    case __NR_ptrace: KIND(s,"ptrace"); s->arg=a[0]; break;
    case __NR_setuid: case __NR_setresuid: KIND(s,"setuid"); s->arg=a[0]; break;
    case __NR_capset: KIND(s,"capset");break;
    case __NR_mount: KIND(s,"mount");PATH(s,a[1]);break;
    case __NR_unshare: KIND(s,"unshare");s->arg=a[0];break;
    case __NR_setns: KIND(s,"setns");s->arg=a[1];break;
    default: return 0;
    }return 1;
}
