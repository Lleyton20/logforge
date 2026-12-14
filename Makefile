CC      ?= gcc
CFLAGS  ?= -O2
# override so command-line CFLAGS (e.g. CI's "-O2 -Werror") still gets
# the flags the build depends on.
override CFLAGS += -std=c11 -Wall -Wextra -Wpedantic -Iinclude \
           -D_POSIX_C_SOURCE=200809L
LDFLAGS ?=

SRC     := $(wildcard src/*.c)
LIB_SRC := $(filter-out src/main.c,$(SRC))
BUILD   := build

BIN       := $(BUILD)/logforge
TEST_BIN  := $(BUILD)/test_logforge
ASAN_BIN  := $(BUILD)/logforge-asan
ASAN_TEST := $(BUILD)/test_logforge-asan

SANFLAGS := -fsanitize=address,undefined -fno-sanitize-recover=all \
            -fno-omit-frame-pointer -g

.PHONY: all test asan demo bench clean

all: $(BIN)

$(BUILD):
	mkdir -p $(BUILD)

$(BIN): $(SRC) include/logforge.h | $(BUILD)
	$(CC) $(CFLAGS) $(SRC) -o $@ $(LDFLAGS)

$(TEST_BIN): tests/test_main.c $(LIB_SRC) include/logforge.h | $(BUILD)
	$(CC) $(CFLAGS) tests/test_main.c $(LIB_SRC) -o $@ $(LDFLAGS)

test: $(TEST_BIN)
	./$(TEST_BIN)

$(ASAN_BIN): $(SRC) include/logforge.h | $(BUILD)
	$(CC) $(CFLAGS) $(SANFLAGS) $(SRC) -o $@ $(LDFLAGS)

$(ASAN_TEST): tests/test_main.c $(LIB_SRC) include/logforge.h | $(BUILD)
	$(CC) $(CFLAGS) $(SANFLAGS) tests/test_main.c $(LIB_SRC) -o $@ $(LDFLAGS)

# ASan + UBSan + LeakSanitizer (on by default with ASan on Linux)
# over the full test suite and a generated demo log.
asan: $(ASAN_TEST) $(ASAN_BIN)
	./$(ASAN_TEST)
	python3 tools/gen_logs.py --lines 20000 --seed 7 \
	    --output $(BUILD)/asan-demo.log
	./$(ASAN_BIN) $(BUILD)/asan-demo.log > /dev/null
	./$(ASAN_BIN) --json $(BUILD)/asan-demo.log > /dev/null
	@echo "asan: clean"

demo: $(BIN)
	./demo.sh

bench: $(BIN)
	./tools/bench.sh

clean:
	rm -rf $(BUILD)
