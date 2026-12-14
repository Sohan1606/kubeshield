#pragma once
#include <linux/types.h>
/* Only metadata crosses this ABI. No environment, packet bodies, arguments,
 * register contents or file contents are forwarded. */
struct sample {
    __u64 cgroup, ns;
    __u32 pid, tid, ppid, uid, arg;
    __s32 fd;
    __u16 family, port;
    __u8 addr[16], _type_hint;
    char kind[16], comm[16], parent[16], path[160], dns[96], verb[8];
};
