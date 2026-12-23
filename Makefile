.PHONY: setup web serve demo eval test

setup:
	python3 -m venv .venv
	.venv/bin/pip install -e ".[dev]"
	cd web && npm ci

web:
	cd web && npm run build

serve: web
	.venv/bin/controlroom serve

demo:
	.venv/bin/controlroom demo

eval:
	.venv/bin/controlroom eval

test:
	.venv/bin/ruff check . && .venv/bin/ruff format --check .
	.venv/bin/pytest
	cd web && npm test
