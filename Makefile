.PHONY: build clean deps test fuzz install uninstall ui update-ui dev-ui diamtest n5sim

BINARY=hss
APP_VERSION=1.7.0
API_VERSION=1.4.2
VERSION_PKG=github.com/svinson1121/vectorcore-hss/internal/version
GO_LDFLAGS=-X $(VERSION_PKG).AppVersion=$(APP_VERSION) -X $(VERSION_PKG).APIVersion=$(API_VERSION)
FUZZ_TIME?=30s
PREFIX=/opt/vectorcore
BINDIR=$(PREFIX)/bin
ETCDIR=$(PREFIX)/etc
LOGDIR=$(PREFIX)/log
SYSTEMD=/lib/systemd/system/

build: ui deps
	mkdir -p bin
	go build -ldflags "$(GO_LDFLAGS)" -o bin/$(BINARY) ./cmd/hss

ui: ## Build the React UI (requires Node.js / npm)
	cd web && npm ci && npm run build

update-ui: ## Update the npm modules within the ranges of web/package.json, then build the UI
	cd web && npm update && npm run build
	cd web && npm audit || echo "warnings are left, see above"

dev-ui: ## Start Vite dev server (proxies API to localhost:8080)
	cd web && npm ci && npm run dev

diamtest: ## Build the Diameter test/load client (air/ulr/pur/suite/load/storm)
	mkdir -p bin
	go build -o bin/diamtest ./cmd/diamtest

n5sim: ## Build the N5 (VoNR) P-CSCF/SMF test client (suite/smf/register/call)
	mkdir -p bin
	go build -o bin/n5sim ./cmd/n5sim

deps:
	go mod tidy

test: ## Formatting, go vet and all tests with race detection, as in CI
	test -z "$$(gofmt -l cmd internal web/embed.go)"
	go vet ./...
	go test -race ./...

fuzz:
	go test ./internal/gsup -run '^$$' -fuzz '^FuzzDecode$$' -fuzztime=$(FUZZ_TIME)
	go test ./internal/gsup -run '^$$' -fuzz '^FuzzParseIDResp$$' -fuzztime=$(FUZZ_TIME)
	go test ./internal/gsup -run '^$$' -fuzz '^FuzzIMSIRoundTrip$$' -fuzztime=$(FUZZ_TIME)
	go test ./internal/udm -run '^$$' -fuzz '^FuzzParseSUPI$$' -fuzztime=$(FUZZ_TIME)
	go test ./internal/eapaka -run '^$$' -fuzz '^FuzzResponse$$' -fuzztime=$(FUZZ_TIME)

install: build
	install -d $(BINDIR)
	install -d $(ETCDIR)
	install -d $(LOGDIR)

	install -m755 bin/$(BINARY) $(BINDIR)/$(BINARY)

	if [ ! -f $(ETCDIR)/hss.yaml ]; then \
		install -m644 config/hss.yaml $(ETCDIR)/hss.yaml; \
	fi

	touch $(LOGDIR)/hss.log
	chmod 644 $(LOGDIR)/hss.log

	install -m644 systemd/vectorcore-hss.service $(SYSTEMD)/vectorcore-hss.service

	systemctl daemon-reload
	systemctl enable vectorcore-hss
	systemctl start vectorcore-hss

clean:
	rm -rf bin/

uninstall:
	systemctl stop vectorcore-hss || true
	systemctl disable vectorcore-hss || true

	rm -f $(BINDIR)/$(BINARY)
	rm -f $(SYSTEMD)/vectorcore-hss.service

	systemctl daemon-reload
