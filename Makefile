CC ?= gcc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror
LDFLAGS ?=
BIN := build
TARGET_LIBS :=

.PHONY: all clean test

all: $(BIN)/target $(BIN)/guard $(BIN)/redteam_patch

$(BIN):
	mkdir -p $(BIN)

$(BIN)/target: src/target.c | $(BIN)
	$(CC) $(CFLAGS) $(TARGET_LIBS) -o $@ $< $(LDFLAGS)

$(BIN)/guard: src/guard.c src/maps.c src/hash.c src/util.c | $(BIN)
	$(CC) $(CFLAGS) -pthread -o $@ $^ $(LDFLAGS)

$(BIN)/redteam_patch: tests/redteam_patch.c | $(BIN)
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

clean:
	rm -rf $(BIN)

test: all
	@echo "Build OK. See README.md for run instructions."
