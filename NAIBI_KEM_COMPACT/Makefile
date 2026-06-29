# NAIBI-compact-KEM — suite build driver.
#
# Recurses into the per-directory Makefiles for the three security levels
# (128 / 256 / 512) and both implementation variants:
#
#   Implementations/Reference_Implementation/NAIBI_COMPACT_{128,256,512}
#   Implementations/Optimized_Implementation/NAIBI_COMPACT_{128,256,512}
#
# => 3 levels x 2 variants = 6 build directories.
#
# Usage:
#   make            # build every binary in every directory (alias: make all)
#   make test       # build + run every self-test
#   make kat        # (re)generate every KAT test-vector file
#   make bench      # build + run every Self-Assessment benchmark
#   make clean      # clean every directory
#   make list       # print the 6 build directories
#
# Scope selectors:
#   make ref | opt          # only reference or only optimized (AVX2) variants
#   make test-ref | test-opt
#
# Parallel builds are supported, e.g.  make -j6 all
#
# The optimized variants require an AVX2-capable x86 toolchain; build only the
# reference variants with `make ref` (or `make test-ref`) on other platforms.

Q := --no-print-directory

LEVELS := 128 256 512
IMPL   := Implementations
INST   := NAIBI_COMPACT
REF    := Reference_Implementation
OPT    := Optimized_Implementation

REF_DIRS := $(foreach L,$(LEVELS),$(IMPL)/$(REF)/$(INST)_$(L))
OPT_DIRS := $(foreach L,$(LEVELS),$(IMPL)/$(OPT)/$(INST)_$(L))
ALL_DIRS := $(foreach L,$(LEVELS),$(IMPL)/$(REF)/$(INST)_$(L) $(IMPL)/$(OPT)/$(INST)_$(L))

# For every build directory generate explicit phony targets that forward the
# action to that directory's own Makefile (explicit targets run reliably as
# prerequisites and parallelise under -j).
define DIR_rules
BUILD@$(1):  ; @$$(MAKE) $$(Q) -C "$(1)" all
TEST@$(1):   ; @echo "==== test  $(1) ===="; $$(MAKE) $$(Q) -C "$(1)" test
KAT@$(1):    ; @echo "==== kat   $(1) ===="; $$(MAKE) $$(Q) -C "$(1)" kat
BENCH@$(1):  ; @echo "==== bench $(1) ===="; $$(MAKE) $$(Q) -C "$(1)" bench
CLEAN@$(1):  ; @$$(MAKE) $$(Q) -C "$(1)" clean
.PHONY: BUILD@$(1) TEST@$(1) KAT@$(1) BENCH@$(1) CLEAN@$(1)
endef
$(foreach d,$(ALL_DIRS),$(eval $(call DIR_rules,$(d))))

.PHONY: all test kat bench clean list help ref opt test-ref test-opt

all:   $(ALL_DIRS:%=BUILD@%)
	@echo "All NAIBI-compact-KEM binaries built ($(words $(ALL_DIRS)) directories)."

test:  $(ALL_DIRS:%=TEST@%)
	@echo; echo "ALL NAIBI-compact-KEM SELF-TESTS PASSED ($(words $(ALL_DIRS)) directories)."

kat:   $(ALL_DIRS:%=KAT@%)
	@echo; echo "All KAT vectors generated."

bench: $(ALL_DIRS:%=BENCH@%)
	@echo; echo "All benchmarks complete."

clean: $(ALL_DIRS:%=CLEAN@%)
	@echo "All build directories cleaned."

ref:      $(REF_DIRS:%=BUILD@%)
opt:      $(OPT_DIRS:%=BUILD@%)
test-ref: $(REF_DIRS:%=TEST@%)
	@echo; echo "ALL REFERENCE SELF-TESTS PASSED."
test-opt: $(OPT_DIRS:%=TEST@%)
	@echo; echo "ALL OPTIMIZED SELF-TESTS PASSED."

list:
	@printf '%s\n' $(ALL_DIRS)

help:
	@sed -n '1,33p' $(firstword $(MAKEFILE_LIST))
