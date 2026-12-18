.PHONY: build test integration canary clean install

build:
	go build -o apt-find-repo ./cmd/apt-find-repo

test:
	go test -v ./...

integration:
	go test -tags=integration -count=1 ./...

canary:
	APT_FIND_REPO_LIVE_CANARY=1 go test -tags=integration -v -count=1 -run '^TestLiveCanary$' ./internal/finder

clean:
	rm -f apt-find-repo
	rm -rf .cache .go build/*

install: build
	install -D -m 0755 apt-find-repo $(DESTDIR)/usr/bin/apt-find-repo
	install -D -m 0644 docs/apt-find-repo.1 $(DESTDIR)/usr/share/man/man1/apt-find-repo.1

deb:
	dpkg-buildpackage -us -uc -b

man:
	man ./docs/apt-find-repo.1
