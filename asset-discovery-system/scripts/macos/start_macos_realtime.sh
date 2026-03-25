#!/bin/bash
# Wrapper → unified pipeline (same as start_enhanced_capture.sh / run_capture_pipeline.sh).
#
# Usage:
#   ./scripts/macos/start_macos_realtime.sh          # default en0
#   ./scripts/macos/start_macos_realtime.sh en1
#   ./scripts/macos/start_macos_realtime.sh --no-docker en0
#
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/run_capture_pipeline.sh" "$@"
