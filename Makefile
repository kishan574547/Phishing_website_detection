.PHONY: setup build-c data features train robustness test api ui build-ui demo clean all

PYTHON := python
NPM := npm

setup:
	$(PYTHON) -m pip install -r requirements.txt
	cd frontend && $(NPM) install

build-c:
	@echo Compiling C99 native URL parsing & lexical engine...
	cd c_engine && $(PYTHON) -c "import subprocess, os; os.system('gcc -std=c99 -O3 -Wall -Wextra -Iinclude src/url_parser.c src/lexical.c src/rule_engine.c src/main.c -o c_engine.exe')"

data:
	$(PYTHON) src/data/run_pipeline.py

features:
	$(PYTHON) src/features/build_features.py

train:
	$(PYTHON) src/models/run_training.py

robustness:
	$(PYTHON) src/adversarial/run_robustness_lab.py

test:
	$(PYTHON) -m pytest tests/ -v

api:
	$(PYTHON) -m uvicorn backend.main:app --host 127.0.0.1 --port 8000

ui:
	cd frontend && $(NPM) run dev

build-ui:
	cd frontend && $(NPM) run build

demo:
	@echo "=========================================================================="
	@echo " PhishShield: ML-Based Phishing Detection & Red Team Adversarial Lab"
	@echo "=========================================================================="
	@echo "Starting FastAPI backend and Vite frontend services for evaluator demo..."
	$(PYTHON) -c "import webbrowser, time; print('See DEMO.md for 6-minute evaluator presentation walkthrough.')"

all: setup build-c train robustness test build-ui
	@echo "All engineering and security components validated."
	@echo "Launch backend with 'make api' and dashboard with 'make ui'"
