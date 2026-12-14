CLANG ?= clang
TARGET = $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')
CFLAGS_BPF = -Wall -Werror -g -O2 -target bpf -D__TARGET_ARCH_$(TARGET) -I/usr/include/$(shell gcc -dumpmachine) $(BPF_CFLAGS)
.PHONY: all bpf check
all: bpf
	go build -trimpath -o build/agent ./cmd/agent
bpf: build/ring.bpf.o build/perf.bpf.o
build/%.bpf.o: $(wildcard pkg/ebpf/*.[ch])
	mkdir -p build
	$(CLANG) $(CFLAGS_BPF) $(if $(filter perf,$*),-DLEGACY) -c pkg/ebpf/syscall_monitor.bpf.c -o $@
check: bpf
	go vet ./...
	go test ./...
