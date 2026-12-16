SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c

REGISTRY_NAME = kind-registry
REGISTRY_HOST = localhost
REGISTRY_PORT = 5002

IMG ?= ${REGISTRY_HOST}:${REGISTRY_PORT}/kubernetes-cedar-authorizer:latest

DOCKER ?= docker

KIND_CLUSTER = kubernetes-cedar-authorizer
export KIND_CLUSTER
# localdev/kind.yaml enables its cgroup v1 settings (see the file) on a host with cgroup v1. Set CGROUP_V1=1 or
# CGROUP_V1= to override the detection.
CGROUP_V1 ?= $(shell [ "$$(stat -fc %T /sys/fs/cgroup 2>/dev/null)" = tmpfs ] && echo 1)
# The kind node image, built from the conditional_authz_4 branch of https://github.com/luxas/kubernetes.
# localdev/kind.yaml names the same image: keep the two in sync.
NODE_IMAGE ?= kindest/node:luxas_conditional_authz_4_latest
# Checkout of that branch, used by `make node-image`
K8S_SRC ?= ../kubernetes

.PHONY: node-image
node-image:
	@if [[ ! -d "${K8S_SRC}/.git" && ! -f "${K8S_SRC}/.git" ]]; then \
		echo "K8S_SRC=${K8S_SRC} is not a git checkout. Clone https://github.com/luxas/kubernetes, check out conditional_authz_4 and pass K8S_SRC=<path>" >&2; exit 1; \
	fi
	kind build node-image "${K8S_SRC}" --image "${NODE_IMAGE}"

.PHONY: registry
registry:
	if [[ "$$(${DOCKER} inspect -f '{{.State.Running}}' "${REGISTRY_NAME}" 2>/dev/null || true)" != 'true' ]]; then \
		${DOCKER} rm -f "${REGISTRY_NAME}" >/dev/null 2>&1 || true; \
		${DOCKER} run \
			-d --restart=always -p "127.0.0.1:${REGISTRY_PORT}:5000" --network bridge --name "${REGISTRY_NAME}" \
			registry:2; \
	fi

.PHONY: image-build
image-build: registry
	$(DOCKER) build -t ${IMG} .
	if [[ "${IMG}" == ${REGISTRY_HOST}:${REGISTRY_PORT}/* ]]; then $(DOCKER) push $(IMG); fi

# The config is inline because `openssl req -addext` needs OpenSSL 1.1.1 or newer.
localdev/mount/certs/server.crt:
	@echo "Generating self-signed certificate and key..."
	@mkdir -p localdev/mount/certs
	openssl req -x509 -newkey rsa:4096 -keyout localdev/mount/certs/server.key \
		-out localdev/mount/certs/server.crt -days 365 -nodes \
		-config <(printf '[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=ext\n[dn]\nCN=kubernetes-cedar-authorizer\nO=kubernetes-cedar-authorizer\n[ext]\nsubjectAltName=DNS:localhost,DNS:kubernetes-cedar-authorizer,IP:127.0.0.1\n')

.PHONY: certs
certs: localdev/mount/certs/server.crt

WEBHOOK_POD = kubernetes-cedar-authorizer-${KIND_CLUSTER}-control-plane

.PHONY: kind
kind: image-build certs
	@echo "Deleting previous kind cluster"
	kind delete cluster --name ${KIND_CLUSTER}
	@echo "Creating kind cluster without the Cedar authorizer during bootstrapping"
	cp localdev/apiserver-authz-config-without-webhook.yaml localdev/mount/apiserver-authz-config.yaml
	sed '$(if $(CGROUP_V1),s/^#v1 //,/^#v1 /d)' localdev/kind.yaml | kind create cluster --name ${KIND_CLUSTER} --config -
	@echo "Creating kubeconfig for the authorizing webhook to communicate with the API server"
	$(DOCKER) exec -i ${KIND_CLUSTER}-control-plane \
		/bin/sh -c '/usr/bin/kubeadm kubeconfig user \
		--org system:authorizers \
		--client-name system:authorizer:kubernetes-cedar-authorizer \
		--validity-period 744h > /kubernetes-cedar-authorizer/webhook-kubeconfig.yaml'
	kubectl apply -f localdev/webhook-rbac.yaml
	./localdev/kind-with-registry.sh
	@echo "Waiting for the webhook pod"
	for i in $$(seq 1 60); do \
		kubectl -n kube-system get pod ${WEBHOOK_POD} >/dev/null 2>&1 && break; sleep 2; \
	done
	kubectl -n kube-system wait --for=condition=Ready pod/${WEBHOOK_POD} --timeout=600s
	@echo "Enabling the webhook in the API server (the authorization config is reloaded on change)"
	cp localdev/apiserver-authz-config-with-webhook.yaml localdev/mount/apiserver-authz-config.yaml

.PHONY: demo
demo:
	./localdev/demo.sh

# The kind end-to-end tests; needs the node image from `make node-image` (see tests/e2e/README.md).
.PHONY: e2e
e2e:
	./tests/e2e/run.sh

.PHONY: reviewable
reviewable:
	cargo fmt
	cargo test --locked --all-targets
	cargo test --locked --manifest-path tests/cases/Cargo.toml

# Fails if a test target lists no tests. The bin targets hold no tests by design. Needs jq.
.PHONY: check-test-targets
check-test-targets:
	@cargo test --locked --all-targets --no-run --message-format=json 2>/dev/null \
		| jq -r 'select(.reason=="compiler-artifact" and .profile.test==true and .executable!=null) | [.target.name,.executable] | @tsv' \
		| while IFS=$$'\t' read -r name exe; do \
			case "$$name" in kubernetes-cedar-authorizer|schema_gen) continue;; esac; \
			n=$$("$$exe" --list 2>/dev/null | grep -c ': test$$' || true); \
			echo "$$name: $$n tests"; \
			if [[ "$$n" -lt 1 ]]; then echo "test target $$name lists no tests" >&2; exit 1; fi; \
		done

SCHEMA_FILE=./localdev/mount/e2e.cedarschema
POLICY_FILE=./localdev/mount/e2e.cedar
SCHEMA_FILENAME=$(shell basename $(SCHEMA_FILE) )

## Run a local docker container. docker needs absolute paths for -v. CURDIR is set by make to the directory it runs in
## (also with `make -C <dir>`).
.PHONY: local-docker
local-docker: certs image-build
	docker run -p 8443:8443 \
		-it \
		--name kubernetes-cedar-authorizer-local \
		--rm \
		 -v $(CURDIR)/localdev/mount/certs:/kubernetes-cedar-authorizer/certs \
		 -v $(abspath ${SCHEMA_FILE}):/kubernetes-cedar-authorizer/${SCHEMA_FILENAME} \
		 -v $(abspath ${POLICY_FILE}):/kubernetes-cedar-authorizer/local.cedar \
		 -e TLS_CERT_PATH=/kubernetes-cedar-authorizer/certs/server.crt \
		 -e TLS_KEY_PATH=/kubernetes-cedar-authorizer/certs/server.key \
		 -e CEDAR_SCHEMA_FILE=/kubernetes-cedar-authorizer/${SCHEMA_FILENAME} \
		 -e CEDAR_POLICY_FILE=/kubernetes-cedar-authorizer/local.cedar \
		 -e AUTHORIZATION_RESPONSE_TYPE=cel \
		 -e RUST_BACKTRACE=full \
		 -e TRACE_STDOUT=true \
		 ${IMG}
