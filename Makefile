SHELL := /bin/bash
SHELLCHECK ?= shellcheck
SCRIPTS := bin/slacksec install.sh $(wildcard tools/*.sh) $(wildcard lib/*.sh) $(wildcard tests/*.sh) configs/rc.sysctl-ifaces configs/slacksec-cron completions/slacksec.bash
PREFIX ?= /opt/slacksec

.PHONY: help lint test check audit diff install uninstall check-install

help: ## Muestra esta ayuda
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

lint: ## bash -n + shellcheck sobre todos los scripts
	@for f in $(SCRIPTS); do bash -n "$$f" || exit 1; done
	@command -v $(SHELLCHECK) >/dev/null || { echo "falta shellcheck (SBo: ShellCheck, o: uvx --from shellcheck-py shellcheck)"; exit 1; }
	$(SHELLCHECK) -x -S style $(SCRIPTS)

test: ## Tests sin root contra arboles /proc y / falsos
	tests/run.sh

check: lint test ## lint + test

audit: ## Audita el sistema en marcha (mejor como root)
	bin/slacksec audit

diff: ## Muestra que cambiaria "slacksec install"
	bin/slacksec diff

install: ## Instala o actualiza slacksec en PREFIX (/opt/slacksec). Como root
	./install.sh --prefix $(PREFIX)

uninstall: ## Borra PREFIX (no toca el sistema ni las copias de seguridad). Como root
	./install.sh --prefix $(PREFIX) --uninstall

check-install: ## Comprueba que la instalacion de PREFIX esta intacta y es solo de root
	./install.sh --prefix $(PREFIX) --check
