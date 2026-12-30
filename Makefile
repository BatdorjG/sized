CC ?= cc
CFLAGS ?= -O2 -g
CFLAGS += -std=gnu11 -Wall -Wextra -Wpedantic -Wformat=2
LDLIBS += -lsqlite3
PREFIX ?= $(HOME)/.local
UNITDIR ?= $(HOME)/.config/systemd/user

.PHONY: all clean test install
all: sized

sized: src/sized.c src/index.c src/index.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ src/sized.c src/index.c $(LDLIBS)

clean:
	rm -f sized

test: sized
	python3 tests/integration.py

install: sized
	install -Dm755 sized "$(DESTDIR)$(PREFIX)/bin/sized"
	install -Dm644 sized.service "$(DESTDIR)$(UNITDIR)/sized.service"
