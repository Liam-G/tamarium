.PHONY: test lint typecheck validate prove audit

test:
	pytest
	python3 -m unittest discover -s tests -v

lint:
	ruff check .
	ruff format --check .

typecheck:
	mypy src

validate:
	tamarium validate
	python3 proofctl.py validate

prove:
	tamarium prove --jobs 1 --timeout 60

audit:
	tamarium audit --jobs 1 --timeout 60
