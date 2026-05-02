.PHONY: install dev lint test clean docker-build docker-run

PYTHON := python3
PIP    := pip
PKG    := eidolon

install:
	@echo ":: Installing eidolon..."
	$(PIP) install --break-system-packages -e .

dev:
	@echo ":: Installing dev deps..."
	$(PIP) install --break-system-packages -e ".[dev]"

lint:
	ruff check $(PKG) tests
	ruff format --check $(PKG) tests

format:
	ruff format $(PKG) tests

test:
	pytest -v --tb=short

clean:
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null; \
	find . -name "*.pyc" -delete; \
	rm -rf dist/ build/ *.egg-info/ .pytest_cache/ reports/

docker-build:
	docker build -t eidolon:latest .

docker-run:
	docker run --rm -it --network host eidolon:latest $(ARGS)
