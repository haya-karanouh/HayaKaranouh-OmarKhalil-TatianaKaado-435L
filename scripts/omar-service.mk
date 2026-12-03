PYTHON ?= python
PYB ?= pyb

.PHONY: install build test package clean
install:
	$(PYTHON) -m pip install -r ../../deployment/requirements-omar-dev.txt

build:
	$(PYB) --no-venvs build

test:
	cd ../.. && $(PYTHON) -m pytest tests/services/test_$(SERVICE).py

package:
	$(PYB) --no-venvs package

clean:
	$(PYB) --no-venvs clean


