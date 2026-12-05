.PHONY: test lint replay compile

test:
	python3 -m pytest -q

lint:
	python3 -m ruff check src tests scripts

replay:
	python3 scripts/replay.py samples/cloudtrail/identity_scenario.json --expect samples/replay/expected_rules.txt --strict

compile:
	python3 scripts/compile_rules.py
