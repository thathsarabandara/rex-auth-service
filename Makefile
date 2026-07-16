.PHONY: help install install-dev lint test clean docker-build run db-upgrade

help:
	@echo "Rex Auth Service - Available Commands"
	@echo "===================================="
	@echo "  make install          Install production dependencies"
	@echo "  make install-dev      Install development dependencies"
	@echo "  make lint             Run linting and type-checks (ruff, mypy)"
	@echo "  make test             Run unit tests with pytest"
	@echo "  make run              Run uvicorn development server"
	@echo "  make db-upgrade       Apply database migrations using Alembic"
	@echo "  make clean            Remove cache files"

install:
	pip install -r requirements.txt

install-dev: install
	pip install -r requirements-dev.txt

lint:
	ruff check .
	mypy app

test:
	pytest -q

run:
	uvicorn app.main:app --reload --port 8000

db-upgrade:
	alembic upgrade head

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.py[co]" -delete
	rm -rf .pytest_cache .mypy_cache .ruff_cache

docker-build:
	docker build -t rex-auth-service:latest .

.DEFAULT_GOAL := help
