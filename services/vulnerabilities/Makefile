PYTHON ?= python3
PYB ?= pyb
ROOT := ../..
.PHONY: install build test clean package profile
install:
	$(PYTHON) -m pip install -r $(ROOT)/requirements-engineering.txt
build:
	$(PYB) build
test:
	$(PYB) test
package:
	$(PYB) package
profile:
	cd $(ROOT) && $(PYTHON) -m scripts.profile_service vulnerabilities
clean:
	$(PYTHON) -c "from pathlib import Path; import shutil; shutil.rmtree(Path('$(ROOT)/artifacts/vulnerabilities'), ignore_errors=True); shutil.rmtree(Path('__pycache__'), ignore_errors=True)"
