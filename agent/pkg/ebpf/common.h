#pragma once
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <asm/unistd.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include "wire.h"
#ifdef LEGACY
/* Separate objects: 5.4 does not even have the newer probe_read helpers. */
#define bpf_probe_read_kernel bpf_probe_read
#define bpf_probe_read_kernel_str bpf_probe_read_str
#define bpf_probe_read_user bpf_probe_read
#define bpf_probe_read_user_str bpf_probe_read_str
#endif
struct task_struct {
    int tgid;
    struct task_struct *real_parent;
    char comm[16];
} __attribute__((preserve_access_index));
struct enter { __u64 pad; long id; unsigned long a[6]; };
struct leave { __u64 pad; long id, ret; };
struct address { __u16 family, port; __u8 data[24]; };
struct iov { void *base; unsigned long len; };
struct msg { void *name; unsigned long namelen; struct iov *io; unsigned long iolen; };
struct pending { __u64 ptr; __u32 len; };
struct { __uint(type,BPF_MAP_TYPE_LRU_HASH); __uint(max_entries,16384);
    __type(key,__u64); __type(value,struct pending); } waits SEC(".maps");
struct { __uint(type,BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries,1);
    __type(key,__u32); __type(value,struct sample); } scratch SEC(".maps");
struct { __uint(type,BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries,1);
    __type(key,__u32); __type(value,__u64); } dropped SEC(".maps");
struct { __uint(type,BPF_MAP_TYPE_ARRAY); __uint(max_entries,1);
    __type(key,__u32); __type(value,__u32); } sampling SEC(".maps");
#ifdef LEGACY
struct { __uint(type,BPF_MAP_TYPE_PERF_EVENT_ARRAY); __uint(key_size,4); __uint(value_size,4); } events SEC(".maps");
#else
struct { __uint(type,BPF_MAP_TYPE_RINGBUF); __uint(max_entries,1 << 23); } events SEC(".maps");
#endif
static __always_inline int skip_hot(void) {
    __u32 k=0,*n=bpf_map_lookup_elem(&sampling,&k);
    return n && *n>1 && bpf_get_prandom_u32() % *n;
}
static __always_inline struct sample *fresh(void) {
    __u32 k=0;
    struct sample *s=bpf_map_lookup_elem(&scratch,&k);
    if(!s) return 0;
    __builtin_memset(s,0,sizeof(*s));
    return s;
}
static __always_inline int output(void *ctx, struct sample *s) {
    __u64 id=bpf_get_current_pid_tgid();
    s->pid=id>>32; s->tid=id; s->uid=bpf_get_current_uid_gid();
    s->ns=bpf_ktime_get_ns(); s->cgroup=bpf_get_current_cgroup_id();
    struct task_struct *t=(void *)bpf_get_current_task();
    struct task_struct *p=BPF_CORE_READ(t,real_parent);
    s->ppid=BPF_CORE_READ(p,tgid);
    bpf_core_read_str(&s->parent,sizeof(s->parent),&p->comm);
    bpf_get_current_comm(&s->comm,sizeof(s->comm));
#ifdef LEGACY
    long rc=bpf_perf_event_output(ctx,&events,BPF_F_CURRENT_CPU,s,sizeof(*s));
#else
    long rc=bpf_ringbuf_output(&events,s,sizeof(*s),0);
#endif
    if(rc<0){ __u32 k=0; __u64 *n=bpf_map_lookup_elem(&dropped,&k); if(n) (*n)++; }
    return 0;
}
#define KIND(s,x) __builtin_memcpy((s)->kind,x,sizeof(x))
#define PATH(s,x) bpf_probe_read_user_str((s)->path,sizeof((s)->path),(void *)(x))
