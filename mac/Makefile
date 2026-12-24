CC = /usr/bin/cc
CFLAGS = -std=gnu11 -O2 -Wall -Wextra -Wshadow -Wconversion
HARDEN = -fstack-protector-strong -D_FORTIFY_SOURCE=2

discord-drover-mac: discord-drover-mac.c
	$(CC) $(CFLAGS) $(HARDEN) -o $@ $<
	/usr/bin/codesign -s - -f -o runtime $@

# Runs without root and without touching pf; uses address/UB sanitizers.
test: discord-drover-mac.c tests/test_relay.py
	$(CC) $(CFLAGS) -g -fsanitize=address,undefined \
	  -fno-sanitize-recover=all -o discord-drover-mac-test discord-drover-mac.c
	python3 -I tests/test_relay.py ./discord-drover-mac-test

clean:
	rm -rf discord-drover-mac discord-drover-mac-test discord-drover-mac-test.dSYM

.PHONY: test clean
