.PHONY: help install install-dev run test coverage clean check zip

help:
	@echo "make install      install runtime dependencies"
	@echo "make install-dev  install runtime + test dependencies"
	@echo "make run          run the development server on :5000"
	@echo "make test         run the test suite"
	@echo "make coverage     run tests with a coverage report"
	@echo "make clean        remove caches and build artefacts"
	@echo "make zip          build StegApp_Final.zip"

install:
	pip install -r requirements.txt

install-dev:
	pip install -r requirements-dev.txt

run:
	STEGAPP_ENV=development python app.py

test:
	python -m pytest tests -q

coverage:
	python -m pytest tests --cov=stegapp --cov-report=term-missing

clean:
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf .pytest_cache .coverage htmlcov build dist *.egg-info StegApp_Final.zip

check:
	python -m compileall -q stegapp app.py

zip: clean check
	@echo "Building StegApp_Final.zip ..."
	@zip -qr StegApp_Final.zip . \
		-x ".git/*" ".venv/*" "venv/*" "*/__pycache__/*" "__pycache__/*" \
		   ".pytest_cache/*" ".env" "uploads/*" "StegApp_Final.zip" "*.pyc"
	@echo "Done: $$(du -h StegApp_Final.zip | cut -f1)"
