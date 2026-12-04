# Furet — recherche d'IOC (empreintes, YARA). Go pur, CGO_ENABLED=0.
VERSION ?= 0.1.0
LDFLAGS := -s -w -X main.version=$(VERSION)
export CGO_ENABLED := 0

.PHONY: all fmt-check vet test dist clean
all: fmt-check vet test dist

fmt-check:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "Fichiers non formatés :"; echo "$$out"; exit 1; fi

vet:
	go vet ./...
	GOOS=windows GOARCH=amd64 go vet ./...
	GOOS=windows GOARCH=arm64 go vet ./...

test:
	go test ./...

dist:
	@for arch in amd64 arm64; do \
		GOOS=windows GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o dist/windows-$$arch/furet.exe . || exit 1; \
	done

clean:
	rm -rf dist
