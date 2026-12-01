#!/usr/bin/env bash
set -euo pipefail
: "${LAB_CODE:?Set reviewed GitHub checkout}" "${LAB_ROOT:?Set existing private bundle}"
: "${EVAL_ROOT:?Set new evaluation workspace}" "${EVAL_REGISTRY:?Set durable registry outside workspace}"
: "${EVAL_IMAGE:?Set existing reviewed runtime image ID}"
LAB_CODE=$(realpath -e -- "$LAB_CODE")
LAB_ROOT=$(realpath -e -- "$LAB_ROOT")
EVAL_ROOT=$(realpath -m -- "$EVAL_ROOT")
EVAL_REGISTRY=$(realpath -m -- "$EVAL_REGISTRY")
for task_path in "$EVAL_ROOT" "$EVAL_REGISTRY"; do
  if [[ "$task_path" == / || "$task_path" == "$HOME" || "$task_path" == "$LAB_ROOT" || "$task_path" == "$LAB_ROOT/"* || "$LAB_ROOT" == "$task_path/"* || "$task_path" == "$LAB_CODE" || "$task_path" == "$LAB_CODE/"* || "$LAB_CODE" == "$task_path/"* ]]; then
    echo 'Use separate, dedicated evaluation/registry directories' >&2; exit 1
  fi
done
if [[ "$EVAL_ROOT" == "$EVAL_REGISTRY" || "$EVAL_ROOT" == "$EVAL_REGISTRY/"* || "$EVAL_REGISTRY" == "$EVAL_ROOT/"* ]]; then
  echo 'Keep durable registry and disposable workspace separate' >&2; exit 1
fi
mkdir -p -- "$EVAL_ROOT" "$EVAL_REGISTRY"
chmod 700 -- "$EVAL_ROOT" "$EVAL_REGISTRY"
docker run --rm --read-only --network none --cpus 2 --memory 1g \
  --pids-limit 128 --cap-drop ALL --security-opt no-new-privileges \
  --user "$(id -u):$(id -g)" --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --mount "type=bind,source=$LAB_CODE/docs/lab-evaluation,target=/app/docs/lab-evaluation,readonly" \
  --mount "type=bind,source=$LAB_ROOT,target=/private,readonly" \
  --mount "type=bind,source=$LAB_ROOT/state,target=/state,readonly" \
  --mount "type=bind,source=$LAB_ROOT/sources.yaml,target=/app/config/supplemental-sources.yaml,readonly" \
  --mount "type=bind,source=$EVAL_ROOT,target=/evaluation-data" \
  --mount "type=bind,source=$EVAL_REGISTRY,target=/evaluation-registry" \
  -e CONTEXT_BASELINE_PATH=/private/context-baseline.json \
  -e SQLITE_TMPDIR=/evaluation-data/.sqlite-tmp \
  -e PYTHONPATH=/app:/app/docs/lab-response:/app/docs/lab-evaluation \
  --entrypoint python "$EVAL_IMAGE" -B -m lab_evaluation "$@"
