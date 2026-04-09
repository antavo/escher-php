DOCKER_COMPOSE ?= docker compose
RUN_IN_PHP = $(DOCKER_COMPOSE) run --rm --user $(shell id -u):$(shell id -g) php

.PHONY: build install test rector rector-dry-run lint shell

build:
	$(DOCKER_COMPOSE) build php

install: build
	$(RUN_IN_PHP) composer install

test: build
	$(RUN_IN_PHP) composer test

rector: build
	$(RUN_IN_PHP) composer rector

rector-dry-run: build
	$(RUN_IN_PHP) vendor/bin/rector process --dry-run --debug

lint: build
	$(RUN_IN_PHP) sh -lc "find src test -name '*.php' -print0 | xargs -0 -n1 php -l"

shell: build
	$(RUN_IN_PHP) sh
