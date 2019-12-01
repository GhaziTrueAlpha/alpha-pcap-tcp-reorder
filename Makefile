CC ?= cc
CFLAGS ?= -std=c11 -Wall -Wextra -O2

all: pcap-reorder

pcap-reorder: src/analyze.c src/pcap_reorder.c src/analyze.h
	$(CC) $(CFLAGS) -o $@ src/analyze.c src/pcap_reorder.c

test: tests/test_analyze.c src/analyze.c src/analyze.h
	$(CC) $(CFLAGS) -o test_analyze tests/test_analyze.c src/analyze.c
	./test_analyze

clean:
	rm -f pcap-reorder test_analyze

.PHONY: all test clean
