#!/bin/bash
# Wrapper → unified pipeline (Zeek + realtime processor + Docker).
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/run_capture_pipeline.sh" "$@"
