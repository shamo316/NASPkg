# NASPkg - PS5 payload (.elf)
# Build:  export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk && make
# Send:   make test PS5_HOST=192.168.1.20

PS5_HOST ?= ps5
PS5_PORT ?= 9021

ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined)
endif

PYTHON ?= python3
ELF    := naspkg.elf

SRCS := src/main.c src/httpd.c src/ftpd.c src/ftp_ps5.c src/smbconn.c src/config.c src/jobs.c \
        src/pkginfo.c src/util.c src/platform_ps5.c gen/index_html.c gen/icon0_png.c \
        third_party/monocypher/monocypher.c

CFLAGS := -O2 -Wall -Werror -Isrc \
          $(shell $(PS5_PAYLOAD_SDK)/bin/prospero-pkg-config libsmb2 --cflags)
LDADD  := $(shell $(PS5_PAYLOAD_SDK)/bin/prospero-pkg-config libsmb2 --libs) \
          -lkernel_sys -lSceSystemService -lSceUserService -lSceAppInstUtil -lSceIpmi \
          -lpthread

all: $(ELF)

gen/index_html.c: assets/index.html tools/embed.py
	mkdir -p gen
	$(PYTHON) tools/embed.py $< index_html > $@

gen/icon0_png.c: assets/icon0.png tools/embed.py
	mkdir -p gen
	$(PYTHON) tools/embed.py $< icon0_png > $@

$(ELF): $(SRCS) $(wildcard src/*.h)
	$(CC) $(CFLAGS) -o $@ $(SRCS) $(LDADD)

clean:
	rm -rf $(ELF) gen

test: $(ELF)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $(ELF)

.PHONY: all clean test
