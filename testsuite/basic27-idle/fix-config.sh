#!/bin/sh
set -e

echo "Patching s2e-config.lua..."

# The searcher picks a random state after each batch, so it can pick the halted
# state several times in a row. Short batches make sure that the other state also
# runs before the halted one wakes up.
cat << EOF >> "$PROJECT_DIR/s2e-config.lua"

pluginsConfig.CUPASearcher.batchTime = 1
EOF
