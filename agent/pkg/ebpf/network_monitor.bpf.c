//go:build ignore

#include "common.h"
struct { __uint(type,BPF_MAP_TYPE_LRU_HASH); __uint(max_entries,32768);
    __type(key,__u64); __type(value,__u8); } sockets SEC(".maps");
static __always_inline __u64 fdkey(__u32 fd) {return (bpf_get_current_pid_tgid()&0xffffffff00000000ULL)|fd;}
static __always_inline void endpoint(struct sample *s,void *ptr) {
    if(!ptr) return;
    struct address sa={};
    if(bpf_probe_read_user(&sa,8,ptr)) return;
    if(sa.family==2) __builtin_memcpy(s->addr,sa.data,4);
    else if(sa.family==10) bpf_probe_read_user(s->addr,16,ptr+8);
    else return;
    s->port=bpf_ntohs(sa.port); s->family=sa.family;
}
/* Copy just a bounded DNS question-name prefix on port 53 (not responses).
 * Userspace validates DNS labels, discards incomplete/compressed names, and
 * reduces the result to a domain suffix before any transmission. */
static __always_inline void question(struct sample *s,void *buf,unsigned long len) {
    if(s->port!=53 || len<=12 || !buf) return;
    __u16 flags;
    if(bpf_probe_read_user(&flags,2,buf+2) || (bpf_ntohs(flags)&0x8000)) return;
    __u32 n=len-12;
    if(n>sizeof(s->dns)) n=sizeof(s->dns);
    if(n) bpf_probe_read_user(s->dns,n,buf+12);
}
static __always_inline int net_event(struct enter *c, struct sample *s) {
    unsigned long *a=c->a; s->fd=a[0];
    switch(c->id){
    case __NR_socket: {
        KIND(s,"socket"); s->arg=a[1]&15; __u64 id=bpf_get_current_pid_tgid();
        struct pending pend={.len=s->arg}; bpf_map_update_elem(&waits,&id,&pend,BPF_ANY); break; }
    case __NR_connect: KIND(s,"connect"); endpoint(s,(void *)a[1]); break;
    case __NR_accept: case __NR_accept4: {
        __u64 id=bpf_get_current_pid_tgid(); struct pending pend={.ptr=a[1]};
        bpf_map_update_elem(&waits,&id,&pend,BPF_ANY); return 0; }
    case __NR_sendto: KIND(s,"sendto"); endpoint(s,(void *)a[4]); question(s,(void *)a[1],a[2]); break;
    case __NR_sendmsg: {
        KIND(s,"sendmsg"); struct msg m={}; struct iov i={};
        bpf_probe_read_user(&m,sizeof(m),(void *)a[1]);
        endpoint(s,m.name);
        if(m.iolen && !bpf_probe_read_user(&i,sizeof(i),m.io)) question(s,i.base,i.len);
        break; }
    case __NR_recvmsg: KIND(s,"recvmsg"); break;
#ifdef __NR_dup2
    case __NR_dup2:
#endif
    case __NR_dup3: KIND(s,"dup2");s->arg=a[1];break;
    default: return 0;
    }
    __u64 key=fdkey(s->fd); __u8 *t=bpf_map_lookup_elem(&sockets,&key);
    if(t && c->id!=__NR_socket) s->_type_hint=*t;
    return 1;
}
SEC("tracepoint/raw_syscalls/sys_exit")
int accept_result(struct leave *ctx){
    if(ctx->id!=__NR_socket && ctx->id!=__NR_accept && ctx->id!=__NR_accept4) return 0;
    __u64 id=bpf_get_current_pid_tgid(); struct pending *pend=bpf_map_lookup_elem(&waits,&id);
    if(!pend) return 0;
    __u64 ptr=pend->ptr;__u8 proto=pend->len; bpf_map_delete_elem(&waits,&id);
    if(ctx->ret<0) return 0;
    if(ctx->id==__NR_socket) {__u64 key=fdkey(ctx->ret);bpf_map_update_elem(&sockets,&key,&proto,BPF_ANY);return 0;}
    struct sample *s=fresh(); if(!s) return 0;
    KIND(s,"accept"); s->fd=ctx->ret; endpoint(s,(void *)ptr); return output(ctx,s);
}
