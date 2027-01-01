//===-- Statistic.cpp -----------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/Stats/Statistic.h"
#include "klee/Stats/StatisticManager.h"

namespace klee {
namespace stats {

std::atomic<unsigned> Statistic::s_id(0);

Statistic::Statistic(const std::string &_name, const std::string &_shortName)
    : mId(s_id.fetch_add(1, std::memory_order_seq_cst)), mName(_name), mShortName(_shortName) {
}

Statistic::~Statistic() {
}

StatisticPtr Statistic::create(const std::string &_name, const std::string &_shortName) {
    auto ret = StatisticPtr(new Statistic(_name, _shortName));
    if (ret != nullptr) {
        getOrCreateStatisticManager()->registerStatistic(ret);
    }

    return ret;
}

Statistic &Statistic::operator+=(const uint64_t addend) {
    getStatisticManager()->incrementStatistic(*this, addend);
    return *this;
}

uint64_t Statistic::getValue() const {
    return getStatisticManager()->getValue(*this);
}

void Statistic::setValue(uint64_t value) {
    return getStatisticManager()->setValue(*this, value);
}

} // namespace stats
} // namespace klee
