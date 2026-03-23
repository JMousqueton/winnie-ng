VENV   := venv
PYTHON := $(VENV)/bin/python
PIP    := $(VENV)/bin/pip
ALEMBIC := $(VENV)/bin/alembic

.DEFAULT_GOAL := help

.PHONY: help install up down logs shell migrate gen-proto revoke

help:  ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
	  awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2}'

install:  ## First-time setup (venv, deps, migrations, CA bootstrap, systemd)
	bash install.sh

up:  ## Start the server (uvicorn + gRPC in same process)
	PYTHONPATH=. $(PYTHON) -m server.main

down:  ## Stop systemd service
	systemctl stop honeypot-server

logs:  ## Follow journald logs
	journalctl -u honeypot-server -f

shell:  ## Activate virtualenv shell
	@echo "Run: source $(VENV)/bin/activate"

migrate:  ## Run Alembic migrations
	PYTHONPATH=. $(ALEMBIC) upgrade head

gen-proto:  ## Regenerate Python stubs from honeypot.proto
	$(PYTHON) -m grpc_tools.protoc \
	  -I server/grpc \
	  --python_out=server/grpc \
	  --grpc_python_out=server/grpc \
	  server/grpc/honeypot.proto
	@# Fix absolute import in generated grpc stub
	@sed -i.bak 's/^import honeypot_pb2/from server.grpc import honeypot_pb2/' \
	  server/grpc/honeypot_pb2_grpc.py && rm -f server/grpc/honeypot_pb2_grpc.py.bak
	@echo "gRPC stubs generated."

revoke:  ## Revoke a node cert: make revoke NODE=<uuid>
ifndef NODE
	$(error NODE is required: make revoke NODE=<uuid>)
endif
	curl -s -X DELETE http://localhost:8000/api/v1/nodes/$(NODE) && echo "Node $(NODE) revoked."
