PY ?= .venv/bin/python
PIP ?= .venv/bin/pip

.PHONY: setup setup-dev pipeline data train evaluate serve serve-prod mirror open-ui test lint format audit verify ui-tests loadtest retrain bootstrap stream-producer docker-build docker-up docker-down clean

setup:
	python3 -m venv .venv && $(PIP) install --upgrade pip && $(PIP) install -r requirements.txt

setup-dev:
	python3 -m venv .venv && $(PIP) install --upgrade pip && $(PIP) install -r requirements-dev.txt

pipeline:
	$(PY) scripts/run_pipeline.py

data:
	$(PY) -m src.dataset_generator

train:
	$(PY) -m src.train

evaluate:
	$(PY) -m src.evaluation

serve:
	$(PY) -m uvicorn service.main:app --host 0.0.0.0 --port 8000 --reload

serve-prod:
	$(PY) -m uvicorn service.main:app --host 0.0.0.0 --port 8000 --workers 2 --no-server-header

mirror:
	$(PY) -m uvicorn service.mirror:app --host 0.0.0.0 --port 8001 --reload

test:
	$(PY) -m pytest

lint:
	$(PY) -m ruff check .

format:
	$(PY) -m ruff format .

audit:
	$(PY) -m pip_audit -r requirements.txt

verify:
	./scripts/verify_all.sh

ui-tests:
	cd dashboard/tests && npm ci --silent && node ui_test.js

open-ui:
	open http://localhost:8000/ui

loadtest:
	$(PY) scripts/mirror_load_test.py --normal 300 --attacks 20

retrain:
	$(PY) -m retraining.retrain --window-hours 72

bootstrap:
	$(PY) -m retraining.retrain --bootstrap --window-hours 48

stream-producer:
	$(PY) -m stream.producer --file data/anomalous_requests.json --rate 20

docker-build:
	docker build -t zero-day-api-detector:local .

docker-up:
	docker compose -f deploy/docker-compose.yml up --build -d

docker-down:
	docker compose -f deploy/docker-compose.yml down -v

clean:
	rm -rf reports/evaluation_report.json reports/retraining_log.jsonl data/*.json data/*.csv data/*.jsonl models/*.pkl models/archive
