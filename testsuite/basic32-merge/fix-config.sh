#!/bin/sh
set -e

echo "Patching s2e-config.lua..."

# Replace the default plugins. They include MultiSearcher, which cannot run together
# with MergingSearcher, because both replace the searcher of S2E.
cat << EOF >> "$PROJECT_DIR/s2e-config.lua"

plugins = {
    "BaseInstructions",
    "MergingSearcher",
}
EOF
