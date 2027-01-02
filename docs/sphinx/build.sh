#!/bin/sh
# The RST renderer in Sphinx and Github are not fully compatible with each other.
# This script makes a copy of the rst sources, patches them, and builds them with Sphinx.
# The original source should be kept as much as possible in Github's dialect so that people
# may use Github to browse the documentation.

# This is optional
GOOGLE_ANALYTICS_ID="$1"

# Copy files into a temp folder, then patch them to make sphinx happy
mkdir -p source
rsync -v -cr --delete ../src/* source/
cp -rp source_templates/* source
# (-i.bak works with both GNU and BSD sed)
(cd source && sed -i.bak 's/number-lines/linenos/g' $(find . -name '*.rst') && find . -name '*.bak' -delete)

make html

echo "Replacing .rst with .html in links"
(cd build/html && sed -i.bak 's/\.rst\"/\.html\"/g' $(find . -name '*.html') && find . -name '*.bak' -delete)

if [ "x${GOOGLE_ANALYTICS_ID}" != "x" ]; then
  echo "Customizing google analytics id"
  (cd build/html && sed -i.bak "s/UA-XXXX-X/${GOOGLE_ANALYTICS_ID}/g" $(find . -name '*.html') && find . -name '*.bak' -delete)
fi

linkchecker ./build/html/index.html
