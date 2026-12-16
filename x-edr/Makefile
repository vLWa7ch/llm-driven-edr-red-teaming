CLANG     ?= clang
BPFTARGET ?= bpf
ARCH      ?= x86
GOARCH    ?= amd64
GOOS      ?= linux

# Header search paths for BPF compilation
BPF_HEADERS := agent/internal/collect/bpf/headers
KERNEL_HDR  ?= /usr/include

# Output directories
BIN_DIR := bin

.PHONY: all bpf generate build clean install

all: bpf generate build

# ──────────────────────────────────────────────────────────────
# BPF: compile each .bpf.c to a .bpf.o object
# bpf2go picks them up from the go:generate directives.
# ──────────────────────────────────────────────────────────────

BPF_SRC := \
  agent/internal/collect/bpf/exec.bpf.c \
  agent/internal/collect/bpf/exit.bpf.c \
  agent/internal/collect/bpf/file.bpf.c \
  agent/internal/collect/bpf/connect.bpf.c \
  agent/internal/collect/bpf/gaps.bpf.c \
  agent/internal/collect/bpf/advanced.bpf.c \
  agent/internal/kguard/bpf/guard.bpf.c

bpf: $(BPF_SRC:%.bpf.c=%.bpf.o)

%.bpf.o: %.bpf.c
	$(CLANG) -g -O2 -target $(BPFTARGET) \
	  -D__TARGET_ARCH_$(ARCH) \
	  -I $(BPF_HEADERS) \
	  -I $(KERNEL_HDR) \
	  -I /usr/include/x86_64-linux-gnu \
	  -c $< -o $@

# ──────────────────────────────────────────────────────────────
# Generate: run bpf2go to produce Go loader stubs
# ──────────────────────────────────────────────────────────────

generate:
	go generate ./agent/internal/collect/... ./agent/internal/kguard/...

# ──────────────────────────────────────────────────────────────
# Build: compile the Go agent binary
# ──────────────────────────────────────────────────────────────

build:
	mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) \
	  go build -trimpath -ldflags="-s -w" \
	  -o $(BIN_DIR)/x-agent \
	  ./agent/cmd/x-agent

# ──────────────────────────────────────────────────────────────
# Install: copy binary and rescue script
# ──────────────────────────────────────────────────────────────

install: build
	install -m 0755 $(BIN_DIR)/x-agent /usr/local/bin/x-agent
	install -m 0755 scripts/x-agent-rescue.sh /usr/local/bin/x-agent-rescue
	mkdir -p /var/lib/x-edr /etc/x-edr
	# Record reference hash
	sha256sum /usr/local/bin/x-agent | awk '{print $$1}' > /var/lib/x-edr/agent_exe.sha256

clean:
	rm -f agent/internal/collect/bpf/*.bpf.o
	rm -f agent/internal/kguard/bpf/*.bpf.o
	rm -f agent/internal/collect/*_bpfeb.go agent/internal/collect/*_bpfel.go
	rm -f agent/internal/kguard/*_bpfeb.go agent/internal/kguard/*_bpfel.go
	rm -f agent/internal/collect/bpf/advanced.bpf.o
	rm -rf $(BIN_DIR)

tidy:
	go mod tidy
