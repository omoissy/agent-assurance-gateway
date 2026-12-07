.PHONY: install test lint demo

install:
	pip install -e ".[dev]"

test:
	pytest -q

lint:
	ruff check src tests

demo:
	PYTHONPATH=src python3 -m aag.demo
