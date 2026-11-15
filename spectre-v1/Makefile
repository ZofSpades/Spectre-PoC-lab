CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -march=native
LDFLAGS ?=

BUILD     := build
BIN       := $(BUILD)/spectre
MITIGATED := $(BUILD)/spectre-mitigated

all: $(BIN)

$(BIN): src/spectre.c ../common/spectre.h | $(BUILD)
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

# Same victim, but with an lfence barrier after the bounds check.
mitigated: $(MITIGATED)

$(MITIGATED): src/spectre.c ../common/spectre.h | $(BUILD)
	$(CC) $(CFLAGS) -DMITIGATE $< -o $@ $(LDFLAGS)

$(BUILD):
	mkdir -p $(BUILD)

run: $(BIN)
	./$(BIN)

clean:
	rm -rf $(BUILD)

.PHONY: all run mitigated clean
