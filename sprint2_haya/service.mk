PYTHON ?= python
PYB ?= pyb

.PHONY: install build test clean package
install:
	"$(PYTHON)" -m pip install -r ../../sprint2_haya/dev.txt

build:
	"$(PYB)" --no-venvs build

test:
	cd ../.. && "$(PYTHON)" -m pytest tests/sprint2_haya/test_$(SERVICE).py

clean:
	"$(PYB)" --no-venvs clean

package:
	"$(PYB)" --no-venvs package
