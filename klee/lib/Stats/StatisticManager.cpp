//===-- StatisticManager.cpp ----------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include <mutex>
#include <sstream>

#include "klee/Stats/StatisticManager.h"

namespace klee {
namespace stats {

static StatisticManagerPtr s_statsManager = nullptr;
static std::mutex s_mutex;

StatisticManager::StatisticManager() {
}
StatisticManager::~StatisticManager() {
}

StatisticManagerPtr getStatisticManager() {
    assert(s_statsManager);
    return s_statsManager;
}

StatisticManagerPtr getOrCreateStatisticManager() {
    std::unique_lock lock(s_mutex);

    if (s_statsManager == nullptr) {
        s_statsManager = StatisticManager::create();
    }
    return s_statsManager;
}

std::string StatisticManager::getCSVHeader() const {
    std::stringstream ss;
    for (size_t i = 0; i < stats.size(); ++i) {
        ss << stats[i]->getName();
        if (i < stats.size() - 1) {
            ss << ",";
        }
    }
    ss << "\n";
    return ss.str();
}

std::string StatisticManager::getCSVLine() const {
    std::stringstream ss;
    for (size_t i = 0; i < globalStats.size(); ++i) {
        ss << globalStats[i];
        if (i < globalStats.size() - 1) {
            ss << ",";
        }
    }
    ss << "\n";
    return ss.str();
}

} // namespace stats
} // namespace klee
