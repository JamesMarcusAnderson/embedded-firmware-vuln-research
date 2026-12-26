CC      ?= gcc
CLANG   ?= clang
CFLAGS  ?= -g -O1 -Wall -Wextra -std=c11 -Iinclude
ASAN    := -fsanitize=address,undefined
BUILD   := build

all: $(BUILD)/parser_vuln $(BUILD)/parser_patched $(BUILD)/parser_vuln_asan $(BUILD)/parser_patched_asan

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/parser_vuln: src/main.c src/parser_vuln.c include/telemetry.h | $(BUILD)
	$(CC) $(CFLAGS) src/main.c src/parser_vuln.c -o $@

$(BUILD)/parser_patched: src/main.c src/parser_patched.c include/telemetry.h | $(BUILD)
	$(CC) $(CFLAGS) src/main.c src/parser_patched.c -o $@

$(BUILD)/parser_vuln_asan: src/main.c src/parser_vuln.c include/telemetry.h | $(BUILD)
	$(CC) $(CFLAGS) $(ASAN) src/main.c src/parser_vuln.c -o $@

$(BUILD)/parser_patched_asan: src/main.c src/parser_patched.c include/telemetry.h | $(BUILD)
	$(CC) $(CFLAGS) $(ASAN) src/main.c src/parser_patched.c -o $@

# libFuzzer targets need clang.
fuzz-vuln: | $(BUILD)
	$(CLANG) $(CFLAGS) -fsanitize=fuzzer,address fuzz/fuzz_target.c src/parser_vuln.c -o $(BUILD)/fuzz_vuln

fuzz-patched: | $(BUILD)
	$(CLANG) $(CFLAGS) -fsanitize=fuzzer,address fuzz/fuzz_target.c src/parser_patched.c -o $(BUILD)/fuzz_patched

corpus:
	python3 tools/make_corpus.py

# Quick regression: valid seeds parse on both builds; the PoC is
# rejected (exit 1, no sanitizer report) by the patched ASan build.
test: all corpus
	./$(BUILD)/parser_vuln fuzz/corpus/seed1_config.bin
	./$(BUILD)/parser_patched fuzz/corpus/seed1_config.bin
	./$(BUILD)/parser_patched_asan poc/crash_min.bin; test $$? -eq 1

clean:
	rm -rf $(BUILD) crashes

.PHONY: all fuzz-vuln fuzz-patched corpus test clean

# Standalone harness driver (same fuzz_target.c, no libFuzzer runtime needed)
$(BUILD)/fuzz_standalone_vuln: fuzz/standalone_driver.c fuzz/fuzz_target.c src/parser_vuln.c include/telemetry.h | $(BUILD)
	$(CC) $(CFLAGS) $(ASAN) fuzz/standalone_driver.c fuzz/fuzz_target.c src/parser_vuln.c -o $@

$(BUILD)/fuzz_standalone_patched: fuzz/standalone_driver.c fuzz/fuzz_target.c src/parser_patched.c include/telemetry.h | $(BUILD)
	$(CC) $(CFLAGS) $(ASAN) fuzz/standalone_driver.c fuzz/fuzz_target.c src/parser_patched.c -o $@
