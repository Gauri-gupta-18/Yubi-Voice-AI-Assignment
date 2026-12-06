.PHONY: run test benchmark

run:
	docker compose up --build

test:
	python -m pytest

benchmark:
	python src/scripts/run_benchmark.py --count 100000 --baseline-count 500 --chunk-size 1000 --seed 42

