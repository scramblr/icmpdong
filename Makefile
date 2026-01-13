CC = gcc
CFLAGS = -Wall -O2 -D_GNU_SOURCE
TARGET = icmp-reset-attack

all: $(TARGET)

$(TARGET): icmp-reset-attack.c
	$(CC) $(CFLAGS) -o $(TARGET) icmp-reset-attack.c

debug:
	$(CC) $(CFLAGS) -g -DDEBUG -o $(TARGET)-debug icmp-reset-attack.c

clean:
	rm -f $(TARGET) $(TARGET)-debug

install:
	cp $(TARGET) /usr/local/bin/

.PHONY: all debug clean install
