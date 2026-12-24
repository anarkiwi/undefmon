# Build and check defmon.asm. See README.md for the targets.

PYTHON       ?= python3
JAVA         ?= java
KICKASS_JAR  ?= /usr/local/kickass/KickAss.jar

OUT          := defmon.asm
BUILD        := build
STATIC_BIN   := artefacts/defmon-static.bin
INPUTS       := $(STATIC_BIN) trace/entrypoints.json tools/re/annotations.toml \
                tools/re/memory.toml $(wildcard tools/re/*.py)
LINTS        := check_schema check_no_hex_in_prose \
                check_no_asm_in_prose check_no_re_narrative check_enum_coverage \
                substitute_hex_refs substitute_byte_refs data_region_coverage \
                callgraph_check
substitute_hex_refs_ARGS := --check
substitute_byte_refs_ARGS := --check

.PHONY: all fetch-static roundtrip sweep lint $(LINTS:%=lint-%) callgraph \
        reg-effects unreachable-triage verify clean distclean

all: $(OUT)

$(STATIC_BIN): tools/fetch_static.py tools/fixtures.py
	$(PYTHON) -m tools.fetch_static

fetch-static: $(STATIC_BIN)

$(OUT): $(INPUTS)
	$(PYTHON) -m tools.re.emit_defmon_source

$(BUILD)/callgraph.json $(BUILD)/reg_effects.json: \
$(BUILD)/%.json: $(INPUTS) | $(BUILD)
	$(PYTHON) -m tools.re.$* --out $@

$(BUILD):
	mkdir -p $@

roundtrip: $(OUT) $(STATIC_BIN) | $(BUILD)
	$(JAVA) -jar $(KICKASS_JAR) $(OUT) -o $(BUILD)/defmon-reassembled.prg
	$(PYTHON) -m tools.roundtrip_check --reassembled $(BUILD)/defmon-reassembled.prg

sweep: $(STATIC_BIN)
	$(PYTHON) -m tools.sweep

callgraph: $(BUILD)/callgraph.json

reg-effects: $(BUILD)/reg_effects.json
	$(PYTHON) -m tools.re.reg_effects --report

unreachable-triage: $(BUILD)/callgraph.json
	$(PYTHON) -m tools.re.unreachable_triage

lint: $(LINTS:%=lint-%)

lint-callgraph_check: $(BUILD)/callgraph.json

$(LINTS:%=lint-%): lint-%: $(STATIC_BIN)
	$(PYTHON) -m tools.re.$* $($*_ARGS)

verify: $(STATIC_BIN) | $(BUILD)
	git show HEAD:$(OUT) > $(BUILD)/committed.asm
	$(MAKE) $(OUT)
	cmp $(OUT) $(BUILD)/committed.asm
	$(MAKE) roundtrip lint

clean:
	rm -rf $(BUILD) $(OUT)

distclean: clean
	rm -f $(STATIC_BIN)
