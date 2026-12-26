PREFIX ?= /usr/local
PAMDIR ?= /usr/lib/security
SYSTEMD_USER_DIR ?= $(HOME)/.config/systemd/user
DBUS_SERVICES_DIR ?= $(HOME)/.local/share/dbus-1/services
SKS_BIN ?= $(PREFIX)/bin/sks
CC ?= cc

.PHONY: all build build-pam test install install-pam install-user uninstall-user clean

all: build build-pam

build:
	@mkdir -p bin
	CGO_ENABLED=0 go build -o bin/sks ./cmd/sks

build-pam:
	@mkdir -p bin
	$(CC) -O2 -Wall -Wextra -Werror -fPIC -shared -o bin/pam_sks.so pam/pam_sks.c -lpam

test:
	go test -v -race ./...

install: build
	install -Dm755 bin/sks $(DESTDIR)$(PREFIX)/bin/sks

install-pam: build-pam
	install -Dm755 bin/pam_sks.so $(DESTDIR)$(PAMDIR)/pam_sks.so

install-user:
	install -d $(SYSTEMD_USER_DIR) $(DBUS_SERVICES_DIR)
	sed 's|@SKS_BIN@|$(SKS_BIN)|g' contrib/systemd/sks.service > $(SYSTEMD_USER_DIR)/sks.service
	sed 's|@SKS_BIN@|$(SKS_BIN)|g' contrib/dbus/org.freedesktop.secrets.service > $(DBUS_SERVICES_DIR)/org.freedesktop.secrets.service
	@echo "Installed user services referencing $(SKS_BIN)."
	@echo "Enable with: systemctl --user daemon-reload && systemctl --user enable --now sks.service"

uninstall-user:
	rm -f $(SYSTEMD_USER_DIR)/sks.service $(DBUS_SERVICES_DIR)/org.freedesktop.secrets.service

clean:
	rm -rf bin/
