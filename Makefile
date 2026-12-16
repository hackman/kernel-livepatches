# CVE-2026-99288 has genuinely different APIs on 5.x vs 6.x
# (INET_MATCH macro vs inet_match inline, tsoff arg in
# tcp_get_cookie_sock, ...). Pick the variant matching the target tree
# so a plain `make` only builds the one that compiles here. In the
# kbuild pass $(VERSION) is the running kernel's major version; in the
# outer `make` pass it is empty and the value below is unused (the
# outer pass only recurses into kbuild). Must be set BEFORE obj-m since
# obj-m is expanded immediately (:=).
ifeq ($(VERSION),5)
CVE_99288_OBJ := cve-2026-99288-livepatch-5.x.o
else
CVE_99288_OBJ := cve-2026-99288-livepatch-6.x.o
endif

# CVE-2026-99362 (nfsd4_sequence DRC out-of-bounds) differs across the nfsd
# rework at 6.17 (array se_slots[] + svc_reserve() vs xarray se_slots +
# svc_reserve_auth() + adaptive slot growth). Pick the variant matching the
# target tree -- same selection style as CVE-2026-99288 above: 7.x for
# VERSION 7 or 6.17+, else 6.x. (Set BEFORE obj-m; obj-m is expanded :=.)
ifeq ($(VERSION),7)
CVE_99362_SRC := cve-2026-99362-livepatch-7.x.o
else ifeq ($(VERSION)-$(shell [ "$(PATCHLEVEL)" -ge 17 ] 2>/dev/null && echo hi),6-hi)
CVE_99362_SRC := cve-2026-99362-livepatch-7.x.o
else
CVE_99362_SRC := cve-2026-99362-livepatch-6.x.o
endif
# Unlike CVE-99288, these modules patch a function in the *nfsd* module and
# need nfsd's private headers (fs/nfsd/*.h), which distro linux-headers
# packages do NOT ship. Resolve them from, in order of preference:
#   1. an explicit NFSD_SRC=/path/to/kernel/fs/nfsd on the command line, or
#   2. the bundled ./nfsd_src/ folder (if it contains state.h).
# If neither is available the modules are left out of obj-m so a plain
# `make` still works (they'd otherwise fail on #include "state.h").
# Example explicit override:
#   make NFSD_SRC=/usr/src/linux-$(shell uname -r | sed 's/-.*//')/fs/nfsd
NFSD_INC :=
ifneq ($(NFSD_SRC),)
NFSD_INC := $(NFSD_SRC)
else ifneq ($(wildcard $(src)/nfsd_src/state.h),)
NFSD_INC := $(src)/nfsd_src
endif

CVE_99362_OBJ :=
ifneq ($(NFSD_INC),)
CVE_99362_OBJ := $(CVE_99362_SRC)
CFLAGS_cve-2026-99362-livepatch-6.x.o += -I$(NFSD_INC)
CFLAGS_cve-2026-99362-livepatch-7.x.o += -I$(NFSD_INC)
endif

# CVE-2026-143467 (vhost used-ring OOB write) patches __vhost_add_used_n() in
# the *vhost* module and needs the vhost private header (drivers/vhost/vhost.h),
# which the distro linux-headers package does NOT ship. Resolve it from, in
# order of preference:
#   1. an explicit VHOST_SRC=/path/to/kernel/drivers/vhost on the command line,
#   2. the bundled ./vhost_src/ folder (if it contains vhost.h).
# If neither is available the module is left out of obj-m so a plain `make`
# still works. Affected kernels are v6.17+ only (the source #errors below that).
VHOST_INC :=
ifneq ($(VHOST_SRC),)
VHOST_INC := $(VHOST_SRC)
else ifneq ($(wildcard $(src)/vhost_src/vhost.h),)
VHOST_INC := $(src)/vhost_src
endif

# The include path applies whenever the headers are available, so an explicit
# single-module build on a non-affected kernel still reaches the clear version
# #error rather than a confusing "vhost.h: No such file".
ifneq ($(VHOST_INC),)
CFLAGS_cve-2026-143467-vhost-used-ring-livepatch.o += -I$(VHOST_INC)
endif

# Only pull into the default `make` on affected kernels (v6.17+), so a plain
# build on older kernels doesn't stop at the #error. Same VERSION/PATCHLEVEL
# selection style as CVE-2026-99362 above.
CVE_143467_OBJ :=
ifneq ($(VHOST_INC),)
ifeq ($(VERSION),7)
CVE_143467_OBJ := cve-2026-143467-vhost-used-ring-livepatch.o
else ifeq ($(VERSION)-$(shell [ "$(PATCHLEVEL)" -ge 17 ] 2>/dev/null && echo hi),6-hi)
CVE_143467_OBJ := cve-2026-143467-vhost-used-ring-livepatch.o
endif
endif

obj-m := filter-functions-ftrace.o filter-functions-livepatch.o \
         ptrace-fix-ftrace.o ptrace-fix-livepatch.o \
         tcp-connect-logger.o udp-send-logger.o \
		 loadavg-lxd-livepatch.o nft-catchall-fix-livepatch.o \
		 cve-2026-98432-livepatch-6.8.o cve-2026-98432-livepatch-6.12.o \
		 $(CVE_99288_OBJ) \
		 $(CVE_99362_OBJ) \
		 cve-2026-98232-scsi-cdl-livepatch.o \
		 cve-2026-139281-nf-ipv6-defrag-livepatch.o \
		 cve-2026-143532-reuseport-bindcache-livepatch.o \
		 cve-2026-145930-tls-skmsg-cursor-livepatch.o \
		 $(CVE_143467_OBJ)
#		 badepoll-livepatch.o

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

# Note: when insmod'd, ".ko" files with '-' in their names register
# under module names where '-' is replaced by '_'.
FT_MOD          := block_functions
LP_MOD          := livepatch_filter
PTRACE_FT_MOD   := ptrace_fix_ftrace
PTRACE_LP_MOD   := ptrace_fix_livepatch
TCL_MOD         := tcp_connect_logger
USL_MOD         := udp_send_logger
LP_LXD          := loadavg_lxd_livepatch
NFT_LP_MOD      := nft_catchall_fix_livepatch
BADEPOLL_LP_MOD	:= badepoll_livepatch
CVE_98432_6_8_MOD   := cve_2026_98432_livepatch_6_8
CVE_98432_6_12_MOD  := cve_2026_98432_livepatch_6_1
CVE_99288_6_X_MOD   := cve_2026_99288_livepatch_6_x
CVE_99288_5_X_MOD   := cve_2026_99288_livepatch_5_x
CVE_99362_6_X_MOD   := cve_2026_99362_livepatch_6_x
CVE_99362_7_X_MOD   := cve_2026_99362_livepatch_7_x



all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

# --- Generic blockers (configurable list) ----------------------------
load-ftrace: all
	sudo insmod filter-functions-ftrace.ko

unload-ftrace:
	sudo rmmod $(FT_MOD)

load-livepatch: all
	sudo insmod filter-functions-livepatch.ko

unload-livepatch:
	echo 0 | sudo tee /sys/kernel/livepatch/$(LP_MOD)/enabled
	@echo "Waiting for livepatch transition to complete..."
	@while [ "$$(cat /sys/kernel/livepatch/$(LP_MOD)/transition 2>/dev/null)" = "1" ]; do sleep 1; done
	sudo rmmod $(LP_MOD)

# --- ptrace exit_mm() dumpability mitigation (commit 31e62c2ebbfd) ----
load-ptrace-ftrace: all
	sudo insmod ptrace-fix-ftrace.ko

unload-ptrace-ftrace:
	sudo rmmod $(PTRACE_FT_MOD)

load-ptrace-livepatch: all
	sudo insmod ptrace-fix-livepatch.ko

unload-ptrace-livepatch:
	echo 0 | sudo tee /sys/kernel/livepatch/$(PTRACE_LP_MOD)/enabled
	@echo "Waiting for livepatch transition to complete..."
	@while [ "$$(cat /sys/kernel/livepatch/$(PTRACE_LP_MOD)/transition 2>/dev/null)" = "1" ]; do sleep 1; done
	sudo rmmod $(PTRACE_LP_MOD)

# --- tcp_v4_connect logger (LIVEPATCH.md tutorial) -------------------
load-tcp-logger: all
	sudo insmod tcp-connect-logger.ko

unload-tcp-logger:
	echo 0 | sudo tee /sys/kernel/livepatch/$(TCL_MOD)/enabled
	@echo "Waiting for livepatch transition to complete..."
	@while [ "$$(cat /sys/kernel/livepatch/$(TCL_MOD)/transition 2>/dev/null)" = "1" ]; do sleep 1; done
	sudo rmmod $(TCL_MOD)

# --- udp_sendmsg logger (sister to tcp-connect-logger) ---------------
load-udp-logger: all
	sudo insmod udp-send-logger.ko

unload-udp-logger:
	echo 0 | sudo tee /sys/kernel/livepatch/$(USL_MOD)/enabled
	@echo "Waiting for livepatch transition to complete..."
	@while [ "$$(cat /sys/kernel/livepatch/$(USL_MOD)/transition 2>/dev/null)" = "1" ]; do sleep 1; done
	sudo rmmod $(USL_MOD)


# --- sysinfo loadavg patch -------------------------------------------
load-loadavg-lxd-livepatch: all
	sudo insmod loadavg-lxd-livepatch.ko

unload-loadavg-lxd-livepatch:
	echo 0 | sudo tee /sys/kernel/livepatch/$(LP_LXD)/enabled
	@echo "Waiting for livepatch transition to complete..."
	@while [ "$$(cat /sys/kernel/livepatch/$(LP_LXD)/transition 2>/dev/null)" = "1" ]; do sleep 1; done
	sudo rmmod $(LP_LXD)

# --- CVE-2026-98432 ipv4 inet_opt/ireq_opt UAF fix -------------------
# Upstream: commit e3f33b0a1d89 (kfree -> kfree_rcu in inet_sock_destruct
# and tcp_v4_reqsk_destructor). Pick the variant matching your kernel.
load-cve-98432-6.8: all
	sudo insmod cve-2026-98432-livepatch-6.8.ko

unload-cve-98432-6.8:
	echo 0 | sudo tee /sys/kernel/livepatch/$(CVE_98432_6_8_MOD)/enabled
	@echo "Waiting for livepatch transition to complete..."
	@while [ "$$(cat /sys/kernel/livepatch/$(CVE_98432_6_8_MOD)/transition 2>/dev/null)" = "1" ]; do sleep 1; done
	sudo rmmod $(CVE_98432_6_8_MOD)

load-cve-98432-6.12: all
	sudo insmod cve-2026-98432-livepatch-6.12.ko

unload-cve-98432-6.12:
	echo 0 | sudo tee /sys/kernel/livepatch/$(CVE_98432_6_12_MOD)/enabled
	@echo "Waiting for livepatch transition to complete..."
	@while [ "$$(cat /sys/kernel/livepatch/$(CVE_98432_6_12_MOD)/transition 2>/dev/null)" = "1" ]; do sleep 1; done
	sudo rmmod $(CVE_98432_6_12_MOD)

# --- CVE-2026-98232 SCSI CDL MODE SENSE length validation -------------
# Upstream commit 3d676e458fe0. Single version-adaptive source: picks the
# pre-6.17 or 6.17+ body of scsi_cdl_enable() at compile time. Patches the
# scsi_mod module.
SCSI_CDL_MOD := cve_2026_98232_scsi_cdl_livepatch
load-scsi-cdl: all
	sudo insmod cve-2026-98232-scsi-cdl-livepatch.ko

unload-scsi-cdl:
	echo 0 | sudo tee /sys/kernel/livepatch/$(SCSI_CDL_MOD)/enabled
	@echo "Waiting for livepatch transition to complete..."
	@while [ "$$(cat /sys/kernel/livepatch/$(SCSI_CDL_MOD)/transition 2>/dev/null)" = "1" ]; do sleep 1; done
	sudo rmmod $(SCSI_CDL_MOD)

# --- CVE-2026-23111 nft_map_catchall_activate UAF fix ----------------
load-nft-fix: all
	sudo insmod nft-catchall-fix-livepatch.ko

unload-nft-fix:
	echo 0 | sudo tee /sys/kernel/livepatch/$(NFT_LP_MOD)/enabled
	@echo "Waiting for livepatch transition to complete..."
	@while [ "$$(cat /sys/kernel/livepatch/$(NFT_LP_MOD)/transition 2>/dev/null)" = "1" ]; do sleep 1; done

# --- CVE-2026-46242 ep_remove fix ----------------
load-badepoll-fix: all
	sudo insmod badepoll-livepatch.ko

unload-badepoll-fix:
	echo 0 | sudo tee /sys/kernel/livepatch/$(BADEPOLL_LP_MOD)/enabled
	@echo "Waiting for livepatch transition to complete..."
	@while [ "$$(cat /sys/kernel/livepatch/$(BADEPOLL_LP_MOD)/transition 2>/dev/null)" = "1" ]; do sleep 1; done
	sudo rmmod $(BADEPOLL_LP_MOD)

# --- CVE-2026-99288 unhashed-socket established-lookup UAF fix --------
# Upstream: commit 4e2b3ef19e0e ("inet: reject unhashed sockets during
# established lookups"). Add an unhashed-node guard to the IPv4/IPv6
# established ehash lookups and defer the SYN-cookie reqsk free. The
# Makefile auto-selects the 5.x or 6.x source for the running kernel.
load-cve-99288-6.x: all
	sudo insmod cve-2026-99288-livepatch-6.x.ko

unload-cve-99288-6.x:
	echo 0 | sudo tee /sys/kernel/livepatch/$(CVE_99288_6_X_MOD)/enabled
	@echo "Waiting for livepatch transition to complete..."
	@while [ "$$(cat /sys/kernel/livepatch/$(CVE_99288_6_X_MOD)/transition 2>/dev/null)" = "1" ]; do sleep 1; done
	sudo rmmod $(CVE_99288_6_X_MOD)

load-cve-99288-5.x: all
	sudo insmod cve-2026-99288-livepatch-5.x.ko

unload-cve-99288-5.x:
	echo 0 | sudo tee /sys/kernel/livepatch/$(CVE_99288_5_X_MOD)/enabled
	@echo "Waiting for livepatch transition to complete..."
	@while [ "$$(cat /sys/kernel/livepatch/$(CVE_99288_5_X_MOD)/transition 2>/dev/null)" = "1" ]; do sleep 1; done
	sudo rmmod $(CVE_99288_5_X_MOD)

# --- CVE-2026-99362 nfsd4_sequence DRC out-of-bounds -----------------
# Patches nfsd4_sequence() in the nfsd module. REQUIRES the nfsd private
# headers at build time (NFSD_SRC) and that nfsd is loaded before enabling
# (static symbols are resolved from kallsyms). Upstream: 35ff1a7a7e38.
load-cve-99362-6.x: all
	sudo modprobe nfsd 2>/dev/null || true
	sudo insmod cve-2026-99362-livepatch-6.x.ko

unload-cve-99362-6.x:
	echo 0 | sudo tee /sys/kernel/livepatch/$(CVE_99362_6_X_MOD)/enabled
	@echo "Waiting for livepatch transition to complete..."
	@while [ "$$(cat /sys/kernel/livepatch/$(CVE_99362_6_X_MOD)/transition 2>/dev/null)" = "1" ]; do sleep 1; done
	sudo rmmod $(CVE_99362_6_X_MOD)

load-cve-99362-7.x: all
	sudo modprobe nfsd 2>/dev/null || true
	sudo insmod cve-2026-99362-livepatch-7.x.ko

unload-cve-99362-7.x:
	echo 0 | sudo tee /sys/kernel/livepatch/$(CVE_99362_7_X_MOD)/enabled
	@echo "Waiting for livepatch transition to complete..."
	@while [ "$$(cat /sys/kernel/livepatch/$(CVE_99362_7_X_MOD)/transition 2>/dev/null)" = "1" ]; do sleep 1; done
	sudo rmmod $(CVE_99362_7_X_MOD)

# --- CVE-2026-139281 IPv6 conntrack nexthdr-offset truncation ---------
# Upstream commit 48d522b65fb0. Patches ipv6_defrag() in nf_defrag_ipv6
# with a corrected int-based pre-screen. Builds from 5.10 onwards.
NF139281_MOD := cve_2026_139281_nf_ipv6_defrag_livepatch
load-cve-139281: all
	sudo modprobe nf_defrag_ipv6 2>/dev/null || true
	sudo insmod cve-2026-139281-nf-ipv6-defrag-livepatch.ko

unload-cve-139281:
	echo 0 | sudo tee /sys/kernel/livepatch/$(NF139281_MOD)/enabled
	@echo "Waiting for livepatch transition to complete..."
	@while [ "$$(cat /sys/kernel/livepatch/$(NF139281_MOD)/transition 2>/dev/null)" = "1" ]; do sleep 1; done
	sudo rmmod $(NF139281_MOD)

# --- CVE-2026-143467 vhost used-ring out-of-bounds write (v6.17+) ------
# Upstream commit 5570a998b884. Patches __vhost_add_used_n() in the vhost
# module to split the used-ring write at every wrap. Needs vhost private
# headers at build time (VHOST_SRC or ./vhost_src).
CVE_143467_MOD := cve_2026_143467_vhost_used_ring_livepatch
load-cve-143467: all
	sudo modprobe vhost 2>/dev/null || true
	sudo insmod cve-2026-143467-vhost-used-ring-livepatch.ko

unload-cve-143467:
	echo 0 | sudo tee /sys/kernel/livepatch/$(CVE_143467_MOD)/enabled
	@echo "Waiting for livepatch transition to complete..."
	@while [ "$$(cat /sys/kernel/livepatch/$(CVE_143467_MOD)/transition 2>/dev/null)" = "1" ]; do sleep 1; done
	sudo rmmod $(CVE_143467_MOD)

# --- CVE-2026-143532 SO_REUSEPORT bind-cache port hijack (v6.1+) -------
# Upstream commit f675070191f2. Patches inet_csk_update_fastreuse() (vmlinux)
# to disable the exploitable FASTREUSEPORT_STRICT fast path; version-adaptive
# (2-arg pre-6.18 / 3-arg 6.18+). No private headers needed.
CVE_143532_MOD := cve_2026_143532_reuseport_bindcache_livepatch
load-cve-143532: all
	sudo insmod cve-2026-143532-reuseport-bindcache-livepatch.ko

unload-cve-143532:
	echo 0 | sudo tee /sys/kernel/livepatch/$(CVE_143532_MOD)/enabled
	@echo "Waiting for livepatch transition to complete..."
	@while [ "$$(cat /sys/kernel/livepatch/$(CVE_143532_MOD)/transition 2>/dev/null)" = "1" ]; do sleep 1; done
	sudo rmmod $(CVE_143532_MOD)

install-autoload: all
	sudo install -d -m 0750 $(SBINDIR) $(LPDIR)
	sudo install -m 0750 load-livepatches.sh $(SBINDIR)/load-livepatches.sh
	sudo install -m 0640 load-livepatches.service $(UNITDIR)/load-livepatches.service
	@echo "Staging livepatch modules into $(LPDIR):"
	@for ko in $(LP_KOS); do echo "  $$ko"; sudo install -m 0640 "$$ko" "$(LPDIR)/$$ko"; done
	sudo systemctl daemon-reload
	sudo systemctl enable load-livepatches.service
	@echo "Enabled. Loads on next boot; run 'make autoload-now' to apply immediately."

autoload-now:
	sudo systemctl start load-livepatches.service
	sudo systemctl --no-pager status load-livepatches.service || true

# --- Flexible single-module build -----------------------------------
# Build ONE module identified by any of:
#   make cve-2026-139281                               # CVE id (substring)
#   make nf-ipv6-defrag-livepatch                      # name fragment
#   make cve-2026-139281-nf-ipv6-defrag-livepatch.ko   # .c  -> .ko
# The argument is substring-matched against the *.c sources and the
# resolved <basename>.ko is built via kbuild. Ambiguous matches are
# listed and rejected; use a longer fragment to disambiguate.
#
# This is a match-anything rule, so it only fires for goals that no
# explicit/earlier rule handles (all, clean, help, load-*, ...).

define build-one
	@want='$(1)'; \
	matches=`ls *.c 2>/dev/null | awk -v want="$$want" '{sub(/.c$$/,"",$$0);if($$0~ want) print}'`; \
	count=`printf '%s\n' "$$matches" | grep -c .`; \
	if [ "$$count" -eq 0 ]; then echo "make: no module matches '$(1)'" >&2; exit 2; \
	elif [ "$$count" -gt 1 ]; then echo "make: '$(1)' is ambiguous:" >&2; printf '  %s\n' $$matches >&2; exit 2; fi; \
	echo "  BUILD   $$matches.ko"; \
	$(MAKE) -C $(KDIR) M=$(PWD) "$$matches.ko"
endef

%:
	$(call build-one,$@)
%.c: 
	$(call build-one,$(@:.c=.ko))
%.ko:
	$(MAKE) -C $(KDIR) M=$(PWD) $*.ko

.PHONY: all clean \
        load-ftrace unload-ftrace \
        load-livepatch unload-livepatch \
        load-ptrace-ftrace unload-ptrace-ftrace \
        load-ptrace-livepatch unload-ptrace-livepatch \
        load-tcp-logger unload-tcp-logger \
        load-udp-logger unload-udp-logger \
        load-cve-99288-6.x unload-cve-99288-6.x \
        load-cve-99288-5.x unload-cve-99288-5.x
