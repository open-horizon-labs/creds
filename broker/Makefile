GO ?= go
BINDIR = /usr/bin
UNITDIR ?= /usr/lib/systemd/system
BUILD = CGO_ENABLED=0 $(GO) build -trimpath -mod=readonly

.PHONY: broker relay install-broker install-laptop install-relay install-units test
broker:
	$(BUILD) -o creds-broker .

relay:
	$(BUILD) -tags relay -o creds-relay .

install-broker: broker install-units
	install -Dm755 creds-broker $(DESTDIR)$(BINDIR)/creds-broker
	install -Dm644 -t $(DESTDIR)/opt/fleet-approvals fleet_reader.py fleet_migrate.py fleet_publish.py
	install -Dm644 -t $(DESTDIR)$(UNITDIR) ../packaging/systemd/creds-fleet-publish.path ../packaging/systemd/creds-fleet-publish.service

install-laptop: broker
	install -Dm755 creds-broker $(DESTDIR)$(BINDIR)/creds-broker
	install -Dm644 ../packaging/polkit/org.openhorizon.creds.policy $(DESTDIR)/usr/share/polkit-1/actions/org.openhorizon.creds.policy
	install -Dm644 -t $(DESTDIR)$(UNITDIR) ../packaging/systemd/creds-laptop.socket ../packaging/systemd/creds-laptop@.service

install-relay: relay install-units
	install -Dm755 creds-relay $(DESTDIR)$(BINDIR)/creds-relay
	install -Dm644 ../packaging/systemd/relay.conf $(DESTDIR)$(UNITDIR)/fleet-approvals@.service.d/relay.conf

install-units:
	install -d $(DESTDIR)$(UNITDIR)
	install -m644 ../packaging/systemd/fleet-approvals.socket ../packaging/systemd/fleet-approvals@.service $(DESTDIR)$(UNITDIR)/

test:
	$(GO) test ./...
	$(GO) test -tags relay ./...
