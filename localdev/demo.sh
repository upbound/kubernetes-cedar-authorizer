#!/usr/bin/env bash
# Runs the README demo against the kind cluster made by `make kind` and checks the outcomes.
# Each kubectl call is timed, because the webhook has a 3 second timeout (apiserver-authz-config-with-webhook.yaml).
set -uo pipefail

CTX="kind-${KIND_CLUSTER:-kubernetes-cedar-authorizer}"
KUBECTL=(kubectl --context "${CTX}")
failures=0

# run <description> <expect: ok|fail> <pattern the output must match, or -> <command...>
run() {
  local description=$1 expect=$2 pattern=$3
  shift 3
  local start end rc out
  start=$(date +%s%N)
  out=$("$@" 2>&1)
  rc=$?
  end=$(date +%s%N)
  printf '%s (%d ms)\n' "${description}" $(((end - start) / 1000000))
  if { [[ ${expect} == ok && ${rc} -eq 0 ]] || [[ ${expect} == fail && ${rc} -ne 0 ]]; }; then
    echo "  PASS: expected ${expect}, exit code ${rc}"
  else
    echo "  FAIL: expected ${expect}, exit code ${rc}"
    echo "${out}" | sed 's/^/    /'
    failures=$((failures + 1))
  fi
  if [[ ${pattern} != - ]] && ! grep -qi -- "${pattern}" <<<"${out}"; then
    echo "  FAIL: the output does not match '${pattern}'"
    echo "${out}" | sed 's/^/    /'
    failures=$((failures + 1))
  fi
  LAST_OUT=${out}
}

# Clean up from a previous run
"${KUBECTL[@]}" delete secret basic-secret --ignore-not-found >/dev/null 2>&1

# 1. A SelfSubjectAccessReview: only checks that the API server answers ("allowed:" is in every answer,
#    so this passes with a dead webhook too; commands 3 and 5 catch that)
run "1. SelfSubjectAccessReview for alice creating a secret" ok "allowed:" \
  "${KUBECTL[@]}" create --as alice -o yaml -f - <<EOF
apiVersion: authorization.k8s.io/v1
kind: SelfSubjectAccessReview
spec:
  resourceAttributes:
    version: "v1"
    group: ""
    resource: secrets
    verb: create
    namespace: default
EOF

# 2. Not allowed: no policy allows a generic secret
run "2. alice cannot create a generic secret" fail "forbidden" \
  "${KUBECTL[@]}" create secret --as alice generic basic-secret --type=Opaque --from-literal=username=alice --from-literal=password=supersecret

# 3. Allowed: a conditional policy allows basic-auth secrets
run "3. alice can create a basic-auth secret" ok - \
  "${KUBECTL[@]}" create secret --as alice generic basic-secret --type=kubernetes.io/basic-auth --from-literal=username=alice --from-literal=password=supersecret -o yaml

# 4. Not allowed: no policy allows an unconstrained list
run "4. alice cannot list secrets unconstrained" fail "forbidden" \
  "${KUBECTL[@]}" get secrets --as alice

# 5. Allowed: a conditional policy allows listing with a field selector
run "5. alice can list secrets with a type field selector" ok - \
  "${KUBECTL[@]}" get secrets --as alice --field-selector type=kubernetes.io/basic-auth -o yaml
if ! grep -q "basic-secret" <<<"${LAST_OUT}"; then
  echo "  FAIL: the list does not contain basic-secret"
  failures=$((failures + 1))
fi

"${KUBECTL[@]}" delete secret basic-secret --ignore-not-found >/dev/null 2>&1

if ((failures > 0)); then
  echo "demo: ${failures} check(s) failed"
  exit 1
fi
echo "demo: all checks passed"
