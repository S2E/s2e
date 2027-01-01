//===-- Searcher.cpp ------------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/Searcher/Searcher.h"
#include "klee/Searcher/DFSSearcher.h"
#include "klee/Searcher/RandomSearcher.h"

#include "llvm/Support/CommandLine.h"

using namespace llvm;

namespace {
cl::opt<bool> UseDfsSearch("use-dfs-search");
cl::opt<bool> UseRandomSearch("use-random-search");
} // namespace

namespace klee {

Searcher::~Searcher() {
}

Searcher *constructUserSearcher() {
    Searcher *searcher = 0;

    if (UseRandomSearch) {
        searcher = new RandomSearcher();
    } else if (UseDfsSearch) {
        searcher = new DFSSearcher();
    } else {
        searcher = new DFSSearcher();
    }

    return searcher;
}

} // namespace klee
