# Copyright (c) 2026, Vitaly Chipounov
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

TARGET=basic32-merge
SOURCE=merge.c

# The makefile of the test BIOS builds the image. VPATH lets it find the source
# of the test, which provides main() instead of guest/s2ebios/main.c.
S2EBIOS=$(S2ESRC)/guest/s2ebios
BIOS_SOURCE=s2e-bios-low.c libc/string.c $(SOURCE)

TARGETS=bios64-$(TARGET).bin bios32-$(TARGET).bin

all: $(TARGETS)

# This always runs, because the makefile of the BIOS tracks the dependencies.
bios%-$(TARGET).bin: FORCE
	mkdir -p bios$*-build
	$(MAKE) -C bios$*-build -f $(S2EBIOS)/Makefile BITS=$* VPATH="$(S2EBIOS) $(CURDIR)" \
	    S2E_BIOS_C_SOURCE="$(BIOS_SOURCE)" S2E_BIOS_ASM_TESTS=
	cp bios$*-build/s2e-bios.bin $@

FORCE:

.PHONY: all clean FORCE

clean:
	rm -rf $(TARGETS) bios64-build bios32-build
