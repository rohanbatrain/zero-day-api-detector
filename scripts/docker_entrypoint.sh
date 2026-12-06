#!/bin/sh
# Container entrypoint.
#
# In the reference compose stack a one-shot "trainer" service runs
#   command: ["ensure-model"]
# which trains the synthetic Phase-1 model exactly once if it is missing.
# The detector and mirror then start from the shared volume.
#
# Production deployments should mount a reviewed model artifact and leave
# AUTO_TRAIN=false (the default).
set -eu

AUTO_TRAIN="${AUTO_TRAIN:-false}"
MODEL_PATH="${MODEL_PATH:-/app/models/isolation_forest.pkl}"

if [ "$AUTO_TRAIN" = "true" ] && [ ! -f "$MODEL_PATH" ]; then
  echo "entrypoint: model not found at $MODEL_PATH; running the offline pipeline"
  python scripts/run_pipeline.py
fi

if [ "${1:-}" = "ensure-model" ]; then
  echo "entrypoint: model ready at $MODEL_PATH"
  exit 0
fi

exec "$@"
