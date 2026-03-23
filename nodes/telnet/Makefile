VENV   := venv
PYTHON := $(VENV)/bin/python
PIP    := $(VENV)/bin/pip

.DEFAULT_GOAL := help

.PHONY: help install up gen-proto

help:
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
	  awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2}'

install: ## Create venv, install deps, generate gRPC stubs
	python3 -m venv $(VENV)
	$(PIP) install --quiet --upgrade pip
	$(PIP) install --quiet -r requirements.txt
	@$(MAKE) gen-proto
	@[ -f .env ] || cp .env.example .env && echo "Created .env — edit it before running"

gen-proto: ## Generate gRPC Python stubs from honeypot.proto
	$(PYTHON) -m grpc_tools.protoc \
	  -I proto \
	  --python_out=proto \
	  --grpc_python_out=proto \
	  proto/honeypot.proto
	@sed -i.bak 's/^import honeypot_pb2/from proto import honeypot_pb2/' \
	  proto/honeypot_pb2_grpc.py && rm -f proto/honeypot_pb2_grpc.py.bak
	@echo "gRPC stubs generated."

up: ## Start the Telnet honeypot node
	PYTHONPATH=. $(PYTHON) main.py
