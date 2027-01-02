#!/bin/sh

set -e

. ${TESTSUITE_ROOT}/helpers.sh

echo "Patching bootstrap.sh..."

# The test needs one huge page, and the guest kernel reserves none at boot. In
# a guest with little memory, the page cache can take every free 2 MB block, so
# the script drops the cache and compacts the memory first.
sed_in_place 's/^prepare_target "\${TARGET_PATH}"$/sudo sh -c "echo 3 > \/proc\/sys\/vm\/drop_caches; echo 1 > \/proc\/sys\/vm\/compact_memory; echo 1 > \/proc\/sys\/vm\/nr_hugepages"\n&/' "$PROJECT_DIR/bootstrap.sh"
grep -q "nr_hugepages" "$PROJECT_DIR/bootstrap.sh"
