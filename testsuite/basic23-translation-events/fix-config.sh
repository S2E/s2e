#!/bin/sh

set -e

echo "Patching s2e-config.lua..."

cat << EOT >> "$PROJECT_DIR/s2e-config.lua"

add_plugin("TranslationEventChecker")
EOT
