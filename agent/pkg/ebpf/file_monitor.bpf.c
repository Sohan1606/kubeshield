//go:build ignore

#include "common.h"
/* Open events include the original flags. Read/write events include only the
 * descriptor number, never a user buffer. */
static __always_inline int file_event(struct enter *c,struct sample *s) {
    unsigned long *a=c->a;
    switch(c->id) {
#ifdef __NR_open
    case __NR_open: KIND(s,"open"); PATH(s,a[0]); s->arg=a[1]; break;
    case __NR_creat: KIND(s,"create"); PATH(s,a[0]); break;
    case __NR_unlink: KIND(s,"delete"); PATH(s,a[0]); break;
    case __NR_chmod: KIND(s,"chmod"); PATH(s,a[0]); s->arg=a[1]; break;
#endif
    case __NR_openat: KIND(s,"openat"); PATH(s,a[1]); s->arg=a[2]; break;
#ifdef __NR_openat2
    case __NR_openat2: KIND(s,"openat"); PATH(s,a[1]); bpf_probe_read_user(&s->arg,4,(void *)a[2]); break;
#endif
    case __NR_unlinkat: KIND(s,"delete"); PATH(s,a[1]); break;
    case __NR_fchmodat: KIND(s,"chmod"); PATH(s,a[1]); s->arg=a[2]; break;
    case __NR_fchmod: KIND(s,"chmod"); s->fd=a[0]; s->arg=a[1]; break;
    case __NR_read: KIND(s,"read"); s->fd=a[0]; break;
    case __NR_write: KIND(s,"write"); s->fd=a[0]; break;
    default: return 0;
    }
    return 1;
}
