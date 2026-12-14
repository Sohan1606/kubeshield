#include "bridge.h"
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <string.h>
struct probe {
    struct bpf_object *obj;
    struct ring_buffer *ring;
    struct perf_buffer *perf;
    struct bpf_link *links[16];
    unsigned int nlinks;
    struct sample *out;
    unsigned int cap, count;
    __u64 lost;
};
static int collect(void *ctx,void *data,size_t size) {
    struct probe *p=ctx;
    if (size!=sizeof(struct sample) || p->count>=p->cap) {p->lost++;return 0;}
    memcpy(&p->out[p->count++],data,size);return 0;
}
static void perf_event(void *ctx,int cpu,void *data,__u32 size){collect(ctx,data,size);}
static void perf_lost(void *ctx,int cpu,__u64 n){((struct probe*)ctx)->lost+=n;}
void destroy_probes(struct probe *p){
    if(!p) return;
    for(unsigned i=0;i<p->nlinks;i++) bpf_link__destroy(p->links[i]);
    ring_buffer__free(p->ring);perf_buffer__free(p->perf);
    bpf_object__close(p->obj);free(p);
}
struct probe *attach_probes(const char *path,int perf,unsigned int n,int *err){
    struct probe *p=calloc(1,sizeof(*p));
    if(!p){*err=ENOMEM;return NULL;}
    p->obj=bpf_object__open_file(path,NULL);
    if(!p->obj || bpf_object__load(p->obj)) goto fail;
    __u32 key=0;
    if(bpf_map_update_elem(bpf_object__find_map_fd_by_name(p->obj,"sampling"),&key,&n,BPF_ANY)) goto fail;
    int fd=bpf_object__find_map_fd_by_name(p->obj,"events");
    if(perf) p->perf=perf_buffer__new(fd,64,perf_event,perf_lost,p,NULL);
    else p->ring=ring_buffer__new(fd,collect,p,NULL);
    if(!p->ring && !p->perf) goto fail;
    struct bpf_program *prog;
    bpf_object__for_each_program(prog,p->obj){
        if(p->nlinks==16){errno=E2BIG;goto fail;}
        struct bpf_link *l=bpf_program__attach(prog);
        if(!l) goto fail;
        p->links[p->nlinks++]=l;
    }
    return p;
fail:
    *err=errno?errno:EIO;destroy_probes(p);return NULL;
}
int poll_probes(struct probe *p,struct sample *out,unsigned int cap){
    p->cap=cap;p->out=out;p->count=0;
    int rc=p->ring?ring_buffer__poll(p->ring,100):perf_buffer__poll(p->perf,100);
    p->out=NULL;
    return (rc<0 && rc!=-EINTR)?rc:(int)p->count;
}
__u64 lost_count(struct probe *p){
    int cpu=libbpf_num_possible_cpus();__u64 total=p->lost;
    if(cpu<=0) return total;
    __u64 *v=calloc(cpu,sizeof(__u64));__u32 key=0;
    if(v && !bpf_map_lookup_elem(bpf_object__find_map_fd_by_name(p->obj,"dropped"),&key,v))
        for(int i=0;i<cpu;i++) total+=v[i];
    free(v);return total;
}
