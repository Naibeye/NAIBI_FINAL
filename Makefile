# NAIBI — top-level build driver for every KEM and KEX parameter set.
#
# Recurses into the per-directory Makefiles of all four submission suites,
# for the three security levels (128 / 256 / 512) and both implementation
# variants (reference + optimized/AVX2):
#
#   NAIBI_KEM_FULL     Implementations/{Reference_Implementation,Optimized_Implementation}/NAIBI_FULL_{128,256,512}
#   NAIBI_KEM_COMPACT  Implementations/{Reference_Implementation,Optimized_Implementation}/NAIBI_COMPACT_{128,256,512}
#   NAIBI_KEX_FULL     Implementations/{Reference_Implementation,Optimized_Implementation}/NAIBI_FULL_{128,256,512}
#   NAIBI_KEX_COMPACT  Implementations/{Reference_Implementation,Optimized_Implementation}/NAIBI_COMPACT_{128,256,512}
#
# => 4 suites x 3 levels x 2 variants = 24 build directories.
#
# Usage:
#   make            # build every binary in every directory (alias: make all)
#   make test       # build + run every self-test
#   make kat        # (re)generate every KAT test-vector file
#   make bench      # build + run every Self-Assessment benchmark
#   make clean      # clean every directory
#   make list       # print the 24 build directories
#
# Scope selectors (compose freely):
#   make kem | kex                       # only KEM or only KEX suites
#   make kem-full | kem-compact          # one KEM suite
#   make kex-full | kex-compact          # one KEX suite
#   make ref | opt                       # only reference or only optimized variants
#   make test-kem | test-kex             # run self-tests for one family
#   make test-ref | test-opt             # run self-tests for one variant
#
# Parallel builds are supported, e.g.  make -j8 all
#
# The optimized variants require an AVX2-capable x86 toolchain; build only the
# reference variants with `make ref` (or `make test-ref`) on other platforms.

Q := --no-print-directory

LEVELS := 128 256 512

# Per-suite Implementations roots and instance-name prefixes.
KEM_FULL_IMPL    := NAIBI_KEM_FULL/Implementations
KEM_COMPACT_IMPL := NAIBI_KEM_COMPACT/Implementations
KEX_FULL_IMPL    := NAIBI_KEX_FULL/Implementations
KEX_COMPACT_IMPL := NAIBI_KEX_COMPACT/Implementations

KEM_FULL_INST    := NAIBI_FULL
KEM_COMPACT_INST := NAIBI_COMPACT
KEX_FULL_INST    := NAIBI_FULL
KEX_COMPACT_INST := NAIBI_COMPACT

# Variant subfolder names (uniform across the KEM and KEX packages).
KEM_REF := Reference_Implementation
KEM_OPT := Optimized_Implementation
KEX_REF := Reference_Implementation
KEX_OPT := Optimized_Implementation

# --- Directory lists --------------------------------------------------------
# New ICCS layout: <suite>/Implementations/<variant>/<instance>_<level>
KEM_FULL_DIRS    := $(foreach L,$(LEVELS),$(KEM_FULL_IMPL)/$(KEM_REF)/$(KEM_FULL_INST)_$(L)       $(KEM_FULL_IMPL)/$(KEM_OPT)/$(KEM_FULL_INST)_$(L))
KEM_COMPACT_DIRS := $(foreach L,$(LEVELS),$(KEM_COMPACT_IMPL)/$(KEM_REF)/$(KEM_COMPACT_INST)_$(L) $(KEM_COMPACT_IMPL)/$(KEM_OPT)/$(KEM_COMPACT_INST)_$(L))
KEX_FULL_DIRS    := $(foreach L,$(LEVELS),$(KEX_FULL_IMPL)/$(KEX_REF)/$(KEX_FULL_INST)_$(L)       $(KEX_FULL_IMPL)/$(KEX_OPT)/$(KEX_FULL_INST)_$(L))
KEX_COMPACT_DIRS := $(foreach L,$(LEVELS),$(KEX_COMPACT_IMPL)/$(KEX_REF)/$(KEX_COMPACT_INST)_$(L) $(KEX_COMPACT_IMPL)/$(KEX_OPT)/$(KEX_COMPACT_INST)_$(L))

KEM_DIRS := $(KEM_FULL_DIRS) $(KEM_COMPACT_DIRS)
KEX_DIRS := $(KEX_FULL_DIRS) $(KEX_COMPACT_DIRS)
ALL_DIRS := $(KEM_DIRS) $(KEX_DIRS)

# Reference-only / optimized-only views across all four suites.
REF_DIRS := $(foreach L,$(LEVELS), \
              $(KEM_FULL_IMPL)/$(KEM_REF)/$(KEM_FULL_INST)_$(L)       $(KEM_COMPACT_IMPL)/$(KEM_REF)/$(KEM_COMPACT_INST)_$(L) \
              $(KEX_FULL_IMPL)/$(KEX_REF)/$(KEX_FULL_INST)_$(L)       $(KEX_COMPACT_IMPL)/$(KEX_REF)/$(KEX_COMPACT_INST)_$(L))
OPT_DIRS := $(foreach L,$(LEVELS), \
              $(KEM_FULL_IMPL)/$(KEM_OPT)/$(KEM_FULL_INST)_$(L)       $(KEM_COMPACT_IMPL)/$(KEM_OPT)/$(KEM_COMPACT_INST)_$(L) \
              $(KEX_FULL_IMPL)/$(KEX_OPT)/$(KEX_FULL_INST)_$(L)       $(KEX_COMPACT_IMPL)/$(KEX_OPT)/$(KEX_COMPACT_INST)_$(L))

# --- Generic per-directory recursion ----------------------------------------
# For every build directory generate explicit phony targets that forward the
# action to that directory's own Makefile.  Explicit (vs. pattern) targets run
# reliably as prerequisites and parallelise under -j.
#   BUILD@<dir>  TEST@<dir>  KAT@<dir>  BENCH@<dir>  CLEAN@<dir>
define DIR_rules
BUILD@$(1):  ; @$$(MAKE) $$(Q) -C "$(1)" all
TEST@$(1):   ; @echo "==== test  $(1) ===="; $$(MAKE) $$(Q) -C "$(1)" test
KAT@$(1):    ; @echo "==== kat   $(1) ===="; $$(MAKE) $$(Q) -C "$(1)" kat
BENCH@$(1):  ; @echo "==== bench $(1) ===="; $$(MAKE) $$(Q) -C "$(1)" bench
CLEAN@$(1):  ; @$$(MAKE) $$(Q) -C "$(1)" clean
.PHONY: BUILD@$(1) TEST@$(1) KAT@$(1) BENCH@$(1) CLEAN@$(1)
endef
$(foreach d,$(ALL_DIRS),$(eval $(call DIR_rules,$(d))))

.PHONY: all test kat bench clean list help \
        kem kex kem-full kem-compact kex-full kex-compact ref opt \
        test-kem test-kex test-ref test-opt

# --- Aggregate targets ------------------------------------------------------
all:   $(ALL_DIRS:%=BUILD@%)
	@echo "All NAIBI KEM/KEX binaries built ($(words $(ALL_DIRS)) directories)."

test:  $(ALL_DIRS:%=TEST@%)
	@echo; echo "ALL NAIBI SELF-TESTS PASSED ($(words $(ALL_DIRS)) directories)."

kat:   $(ALL_DIRS:%=KAT@%)
	@echo; echo "All KAT vectors generated."

bench: $(ALL_DIRS:%=BENCH@%)
	@echo; echo "All benchmarks complete."

clean: $(ALL_DIRS:%=CLEAN@%)
	@echo "All build directories cleaned."

# --- Scope selectors --------------------------------------------------------
kem:          $(KEM_DIRS:%=BUILD@%)
kex:          $(KEX_DIRS:%=BUILD@%)
kem-full:     $(KEM_FULL_DIRS:%=BUILD@%)
kem-compact:  $(KEM_COMPACT_DIRS:%=BUILD@%)
kex-full:     $(KEX_FULL_DIRS:%=BUILD@%)
kex-compact:  $(KEX_COMPACT_DIRS:%=BUILD@%)
ref:          $(REF_DIRS:%=BUILD@%)
opt:          $(OPT_DIRS:%=BUILD@%)

test-kem:     $(KEM_DIRS:%=TEST@%)
	@echo; echo "ALL KEM SELF-TESTS PASSED."
test-kex:     $(KEX_DIRS:%=TEST@%)
	@echo; echo "ALL KEX SELF-TESTS PASSED."
test-ref:     $(REF_DIRS:%=TEST@%)
	@echo; echo "ALL REFERENCE SELF-TESTS PASSED."
test-opt:     $(OPT_DIRS:%=TEST@%)
	@echo; echo "ALL OPTIMIZED SELF-TESTS PASSED."

# --- Introspection ----------------------------------------------------------
list:
	@printf '%s\n' $(ALL_DIRS)

help:
	@sed -n '1,42p' $(firstword $(MAKEFILE_LIST))
