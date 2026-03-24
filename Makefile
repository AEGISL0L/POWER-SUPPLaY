CC      = gcc
CFLAGS  = -O2 -Wall -Wextra -pedantic -std=gnu11
LDFLAGS = -lpthread -lm

SRCDIR  = src
SOURCES = $(SRCDIR)/main.c \
          $(SRCDIR)/logging.c \
          $(SRCDIR)/goertzel.c \
          $(SRCDIR)/cpu_hardening.c \
          $(SRCDIR)/noise_injector.c \
          $(SRCDIR)/rapl_monitor.c \
          $(SRCDIR)/process_detector.c

OBJECTS = $(SOURCES:.c=.o)
TARGET  = powersupplay-mitigationd

PREFIX  = /usr/local
BINDIR  = $(PREFIX)/bin
UNITDIR = /etc/systemd/system

.PHONY: all clean install uninstall

all: $(TARGET)

$(TARGET): $(OBJECTS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

$(SRCDIR)/%.o: $(SRCDIR)/%.c
	$(CC) $(CFLAGS) -I$(SRCDIR) -c -o $@ $<

clean:
	rm -f $(OBJECTS) $(TARGET)

install: $(TARGET)
	install -Dm755 $(TARGET) $(DESTDIR)$(BINDIR)/$(TARGET)
	install -Dm644 powersupplay-mitigation.service $(DESTDIR)$(UNITDIR)/powersupplay-mitigation.service

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/$(TARGET)
	rm -f $(DESTDIR)$(UNITDIR)/powersupplay-mitigation.service
