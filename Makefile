CC = x86_64-w64-mingw32-gcc
VERSION = $(shell git describe --tags --always --dirty)
CFLAGS = -Wall -Os -static -s -ffunction-sections -fdata-sections -DVERSION='"$(VERSION)"'
LDFLAGS = -Wl,--gc-sections
LIBS = -lws2_32 -liphlpapi
TARGET = build/soda.exe
TEST_TARGET = build/test_soda.exe
SRC = $(wildcard src/*.c) 

.PHONY: all clean test

all: build $(TARGET)
	@echo "Build complete: $(TARGET)"

build:
	@mkdir -p build

$(TARGET): $(SRC)
	@echo "Compiling $(SRC)..."
	@$(CC) $(CFLAGS) $(LDFLAGS) -o $(TARGET) $(SRC) $(LIBS)

$(TEST_TARGET): tests/test_soda.c $(SRC)
	@$(CC) $(CFLAGS) $(LDFLAGS) -o $(TEST_TARGET) tests/test_soda.c $(LIBS)

test: build $(TEST_TARGET)
	@$(TEST_TARGET)

clean:
	rm -rf build
	@echo "Cleaned."
