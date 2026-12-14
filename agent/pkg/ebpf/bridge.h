#pragma once
#include "wire.h"
#include <stdlib.h>
struct probe;
struct probe *attach_probes(const char *path, int perf, unsigned int sample_every, int *err);
int poll_probes(struct probe *p, struct sample *out, unsigned int capacity);
__u64 lost_count(struct probe *p);
void destroy_probes(struct probe *p);
