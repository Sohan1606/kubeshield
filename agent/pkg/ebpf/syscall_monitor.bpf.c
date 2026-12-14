//go:build ignore

#include "process_monitor.bpf.c"
#include "network_monitor.bpf.c"
#include "file_monitor.bpf.c"
SEC("tracepoint/raw_syscalls/sys_enter")
int on_call(struct enter *ctx){
    long nr=ctx->id;
    if((nr==__NR_read || nr==__NR_write) && skip_hot()) return 0;
    /* Don't touch per-CPU scratch on unrelated hot paths. */
    if(nr==__NR_close){__u64 key=fdkey(ctx->a[0]); bpf_map_delete_elem(&sockets,&key);return 0;}
    if(nr==__NR_futex || nr==__NR_clock_gettime || nr==__NR_epoll_pwait) return 0;
    struct sample *s=fresh(); if(!s) return 0;
    if(file_event(ctx,s) || process_event(ctx,s) || net_event(ctx,s)) return output(ctx,s);
    return 0;
}
char LICENSE[] SEC("license")="Dual BSD/GPL";
