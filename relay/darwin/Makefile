# From the repository root on macOS (Xcode command line tools):
#   make -C relay/darwin
#   make -C relay/darwin install PEER_UID="$(id -u "$peer")" DESTDIR="$stage"
# Omit DESTDIR as root to install directly. Neither target loads launchd jobs.
# For an existing launchd socket, install-helper alone replaces the binary
# atomically. First provision /etc/fleet-relay/omp-path (one absolute path,
# optional trailing LF, root-owned, not writable by group or others) alongside
# the root-controlled host, known_hosts and private id_ed25519 files.

PLIST = org.fleet-approvals.relay.plist
HELPERS = $(DESTDIR)/Library/PrivilegedHelperTools
DAEMONS = $(DESTDIR)/Library/LaunchDaemons
export PEER_UID

.PHONY: all install install-helper check-peer clean
all: fleet-relay

fleet-relay: relay.m session.h
	xcrun clang -fobjc-arc -O2 -Wall -Wextra -Werror -framework Foundation -lbsm relay.m -o $@

check-peer:
	@case "$$PEER_UID" in ''|0*|*[!0-9]*) echo 'Set PEER_UID to the non-root socket owner UID' >&2; exit 1;; esac
	@test "$$PEER_UID" -lt 4294967295

install-helper: fleet-relay
	@set -eu; umask 022; \
	mkdir -p "$(HELPERS)"; \
	tmp=$$(mktemp "$(HELPERS)/.fleet-relay.XXXXXX"); \
	trap 'rm -f "$$tmp"' EXIT; \
	install -m 0755 fleet-relay "$$tmp"; \
	mv -f "$$tmp" "$(HELPERS)/fleet-relay"

install: check-peer install-helper
	@set -eu; umask 022; \
	mkdir -p "$(DAEMONS)"; \
	tmp=$$(mktemp "$(DAEMONS)/.fleet-relay.XXXXXX"); \
	trap 'rm -f "$$tmp"' EXIT; \
	install -m 0600 "$(PLIST)" "$$tmp"; \
	plutil -replace Sockets.Listener.SockPathOwner -integer "$$PEER_UID" "$$tmp"; \
	chmod 0644 "$$tmp"; \
	mv -f "$$tmp" "$(DAEMONS)/$(PLIST)"

clean:
	rm -f fleet-relay
