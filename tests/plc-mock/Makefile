ifndef OPEN62541_PREFIX
$(error OPEN62541_PREFIX is not set. Please set it to the installation path of open62541.)
endif

ifndef CC
$(info CC is not set. Using default gcc)
CC = gcc
endif

CFLAGS = -I$(OPEN62541_PREFIX)/include -Wall -O2
LDFLAGS = -L$(OPEN62541_PREFIX)/lib64 -lopen62541 -lcrypto -lssl -lwebsockets -lpthread

# Cibles
all: bin/plc-mock 


bin/plc-mock: src/plc-mock.c 
	$(CC) src/plc-mock.c -o bin/plc-mock $(CFLAGS) $(LDFLAGS)
	

clean:
	rm -f bin/plc-mock

clean-all: clean

.PHONY: all clean clean-all
