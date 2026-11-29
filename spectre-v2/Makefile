CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -march=native
LDFLAGS ?=

BUILD := build
BIN   := $(BUILD)/spectre

all: $(BIN)

$(BIN): src/spectre.c ../common/spectre.h | $(BUILD)
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

$(BUILD):
	mkdir -p $(BUILD)

run: $(BIN)
	./$(BIN)

clean:
	rm -rf $(BUILD)

.PHONY: all run clean
