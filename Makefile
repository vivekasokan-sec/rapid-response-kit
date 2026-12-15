.PHONY: verify lab

verify:
	python3 -m ruff check src tests scripts
	python3 -m ruff format --check src tests scripts
	python3 -m mypy src
	python3 -m pytest
	python3 -m rapid_response_kit measure \
	  --cohort samples/measured/cohort.jsonl \
	  --provenance samples/measured/PROVENANCE.json \
	  --check README.md docs/explained/measurement.md

lab:
	bash lab/run.sh
