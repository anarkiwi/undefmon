# Build and check defmon.asm. See README.md for the targets.

PYTHON       ?= python3
JAVA         ?= java
KICKASS_JAR  ?= /usr/local/kickass/KickAss.jar

OUT          := defmon.asm
BUILD        := build
STATIC_BIN   := artefacts/defmon-static.bin
INPUTS       := $(STATIC_BIN) trace/entrypoints.json $(wildcard tools/re/*.toml) \
                $(wildcard tools/re/*.py)

.PHONY: all fetch-static roundtrip sweep lint reg-effects unreachable-triage \
        verify clean distclean

all: $(OUT)

$(STATIC_BIN): tools/fetch_static.py tools/fixtures.py
	$(PYTHON) -m tools.fetch_static

fetch-static: $(STATIC_BIN)

$(OUT): $(INPUTS)
	$(PYTHON) -m tools.re.emit_defmon_source

$(BUILD)/reg_effects.json: $(INPUTS) | $(BUILD)
	$(PYTHON) -m tools.re.reg_effects --out $@

$(BUILD):
	mkdir -p $@

roundtrip: $(OUT) $(STATIC_BIN) | $(BUILD)
	$(JAVA) -jar $(KICKASS_JAR) $(OUT) -o $(BUILD)/defmon-reassembled.prg
	$(PYTHON) -m tools.roundtrip_check --reassembled $(BUILD)/defmon-reassembled.prg

sweep: $(STATIC_BIN)
	$(PYTHON) -m tools.sweep

reg-effects: $(BUILD)/reg_effects.json
	$(PYTHON) -m tools.re.reg_effects --report

unreachable-triage: $(STATIC_BIN)
	$(PYTHON) -m tools.re.unreachable_triage

lint: $(STATIC_BIN)
	$(PYTHON) -m tools.re.lint

verify: $(STATIC_BIN) | $(BUILD)
	git show HEAD:$(OUT) > $(BUILD)/committed.asm
	$(MAKE) $(OUT)
	cmp $(OUT) $(BUILD)/committed.asm
	$(MAKE) roundtrip lint

clean:
	rm -rf $(BUILD) $(OUT)

distclean: clean
	rm -f $(STATIC_BIN)
