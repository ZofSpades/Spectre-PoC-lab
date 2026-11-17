CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -march=native
BUILD   := build
TRIALS  ?= 500

BINS  := $(BUILD)/spectre-none $(BUILD)/spectre-lfence \
         $(BUILD)/spectre-mask $(BUILD)/spectre-select

all: $(BINS)

$(BUILD)/spectre-none: src/spectre.c ../common/spectre.h | $(BUILD)
	$(CC) $(CFLAGS) -DDEF_NONE $< -o $@

$(BUILD)/spectre-lfence: src/spectre.c ../common/spectre.h | $(BUILD)
	$(CC) $(CFLAGS) -DDEF_LFENCE $< -o $@

$(BUILD)/spectre-mask: src/spectre.c ../common/spectre.h | $(BUILD)
	$(CC) $(CFLAGS) -DDEF_MASK $< -o $@

$(BUILD)/spectre-select: src/spectre.c ../common/spectre.h | $(BUILD)
	$(CC) $(CFLAGS) -DDEF_SELECT $< -o $@

$(BUILD):
	mkdir -p $(BUILD)

# Build all four and print the accuracy line of each.
compare: $(BINS)
	@for m in none lfence mask select; do \
		printf '%-8s ' $$m; \
		./$(BUILD)/spectre-$$m $(TRIALS) | grep '^accuracy'; \
	done; true

run: $(BUILD)/spectre-none
	./$(BUILD)/spectre-none

clean:
	rm -rf $(BUILD)

.PHONY: all compare run clean
