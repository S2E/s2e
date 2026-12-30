///
/// Copyright (C) 2010-2016, Dependable Systems Laboratory, EPFL
/// Copyright (C) 2014-2016, Cyberhaven
///
/// Permission is hereby granted, free of charge, to any person obtaining a copy
/// of this software and associated documentation files (the "Software"), to deal
/// in the Software without restriction, including without limitation the rights
/// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
/// copies of the Software, and to permit persons to whom the Software is
/// furnished to do so, subject to the following conditions:
///
/// The above copyright notice and this permission notice shall be included in all
/// copies or substantial portions of the Software.
///
/// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
/// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
/// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
/// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
/// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
/// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
/// SOFTWARE.
///

#ifndef S2E_EXECUTIONSTATE_H
#define S2E_EXECUTIONSTATE_H

#include <klee/ExecutionState.h>
#include <klee/LLVMInterpreterState.h>
#include <klee/Memory.h>

#include "AddressSpaceCache.h"
#include "PluginStateManager.h"
#include "S2EDeviceState.h"
#include "S2EExecutionStateMemory.h"
#include "S2EExecutionStateRegisters.h"
#include "S2EExecutionStateTlb.h"
#include "S2EInheritedState.h"

#include "S2EStatsTracker.h"
#include "S2ETranslationBlock.h"
#include "s2e_config.h"

#include <cpu/cpus.h>

#include <s2e/Plugin.h>

extern "C" {
struct TranslationBlock;
}

// XXX
struct CPUX86State;

#include <llvm/ADT/DenseMap.h>
#include <llvm/ADT/SmallVector.h>
#include <unordered_map>

namespace s2e {

class Plugin;
class PluginState;
class S2EDeviceState;
class S2EExecutionState;

using S2EExecutionStatePtr = boost::intrusive_ptr<S2EExecutionState>;

/// The complete state of one path.
class S2EExecutionState final : public klee::ExecutionState,
                                private klee::IAddressSpaceListener,
                                private klee::IConcretizationListener {
    friend class S2EExecutor;

    static unsigned s_lastSymbolicId;

    // The constructors initialize the members in the order of their declaration, and
    // some members refer to those that are declared before them.

    // A forked state does not inherit the values of these fields.

    ///
    /// \brief State identifier
    ///
    /// This identifier is guaranteed to be unique on each instance of S2E.
    /// It may not be unique across instances, as load balancing may
    /// choose to keep one state in both the child and the parent instance.
    ///
    int m_stateID;

    ///
    /// \brief Globally unique state identifier
    ///
    /// This uniquely identifes a state across all S2E instances.
    ///
    unsigned m_guid;

    /// Set to true when the state is active (i.e., currently selected).
    /// NOTE: for active states, SharedConcrete memory objects are stored
    /// in shared locations, for inactive - in ObjectStates.
    bool m_active;

    bool m_needFinalizeTBExec;

    // A fork copies these members.

    /// The constraints, the concolic values, the symbolic arrays and the memory.
    klee::SymbolicState m_symbolic;

    /// The LLVM code that the path runs.
    klee::LLVMInterpreterState m_llvm;

    /// The interpreters that are running code.
    klee::InterpreterStack m_interpreters;

    S2EInheritedState m_inherited;

    AddressSpaceCache m_asCache;

    S2EExecutionStateRegisters m_registers;

    S2EExecutionStateMemory m_memory;

    S2EDeviceState m_deviceState;

    PluginStateManager m_pluginState;

    // The TLB is empty in a forked state.
    S2EExecutionStateTlb m_tlb;

    /// Copies the state for clone().
    S2EExecutionState(const S2EExecutionState &o, const klee::AssignmentPtr &concolics);

    /// Saves the data that only the active state keeps outside of its own objects.
    void saveActiveState();

    /// Gets writable copies of the objects that the registers and the memory access
    /// directly. The two states share these objects after a fork. The constructor
    /// cannot do this, because it sends notifications that use all the members.
    void acquireObjects();

    void addressSpaceChange(const klee::ObjectKey &key, const klee::ObjectStateConstPtr &oldState,
                            const klee::ObjectStatePtr &newState) override;

    void addressSpaceObjectSplit(const klee::ObjectStateConstPtr &oldObject,
                                 const std::vector<klee::ObjectStatePtr> &newObjects) override;

    void addressSpaceSymbolicStatusChange(const klee::ObjectStatePtr &object, bool becameConcrete) override;

    /// Prints a warning with the instruction that the current interpreter is running.
    void onConcretize(const klee::ref<klee::Expr> &e, const klee::ref<klee::ConstantExpr> &value,
                      const std::string &reason) override;

    std::string getUniqueVarName(const std::string &name, std::string &rawVar);

public:
    explicit S2EExecutionState(klee::LLVMInterpreter &interpreter);
    ~S2EExecutionState();

    klee::SymbolicState &symbolic() override {
        return m_symbolic;
    }

    const klee::SymbolicState &symbolic() const override {
        return m_symbolic;
    }

    klee::InterpreterStack &interpreters() override {
        return m_interpreters;
    }

    const klee::InterpreterStack &interpreters() const override {
        return m_interpreters;
    }

    /// Returns the state of the LLVM interpreter, which may not be active.
    klee::LLVMInterpreterState &llvm() {
        return m_llvm;
    }

    /// Forks the state, which must be active.
    ///
    /// @param concolics the concolic values of the new state, which must not share them
    /// with another state
    S2EExecutionStatePtr clone(const klee::AssignmentPtr &concolics);

    int getID() const {
        return m_stateID;
    }

    int getGuid() const {
        return m_guid;
    }

    ///
    /// \brief Assign a new state id.
    ///
    /// This must only be done by the S2EExecutor when load-balancing
    /// states.
    ///
    void assignGuid(uint64_t guid);

    S2EDeviceState *getDeviceState() {
        return &m_deviceState;
    }

    TranslationBlock *getTb() const;

    /*************************************************/

    PluginStateManager &getPluginStateManager() {
        return m_pluginState;
    }

    /** Returns true if this is the active state */
    inline bool isActive() const {
        return m_active;
    }

    inline bool isZombie() const {
        return m_inherited.m_zombie;
    }
    inline void zombify() {
        m_inherited.m_zombie = true;
    }

    /** Yield the state. */
    bool isYielded() const {
        return m_inherited.m_yielded;
    }

    void setYieldState(bool new_yield_state) {
        m_inherited.m_yielded = new_yield_state;
    }

    ///
    /// \brief Yields the state and raises an exception to exit the cpu loop
    ///
    /// This forces a call to the searcher in order to select the next state.
    /// The next state may or may not be the same as the one that yielded.
    /// It is up to the caller to define a searcher policy
    /// (e.g., enforce that another state is scheduled).
    /// yield() only provides a mechanism.
    ///
    void yield();

    bool isPinned() const {
        return m_inherited.m_pinned;
    }

    void setPinned(bool p) {
        m_inherited.m_pinned = p;
    }

    inline bool isStateSwitchForbidden() const {
        return m_inherited.m_isStateSwitchForbidden;
    }
    inline void setStateSwitchForbidden(bool v) {
        m_inherited.m_isStateSwitchForbidden = v;
    }

    /** Returns true if this state is currently running in concrete mode */
    inline bool isRunningConcrete() const {
        return m_inherited.m_runningConcrete;
    }

    bool getReturnAddress(uint64_t *retAddr);
    bool bypassFunction(unsigned paramCount);

    void jumpToSymbolic() __attribute__((noreturn));
    void jumpToSymbolicCpp();
    bool needToJumpToSymbolic() const;
    void undoCallAndJumpToSymbolic();

    /** Copy concrete values to their proper location, concretizing
        if necessary (most importantly it will concretize CPU registers.
        Note: this is required only to execute generated code,
        other libcpu components access all registers through wrappers. */
    void switchToConcrete();

    /** Copy concrete values to the execution state storage */
    void switchToSymbolic();

    void registerRam(uint64_t size, uint64_t hostAddress, bool isSharedConcrete, const char *name);
    void saveSharedConcreteMemory();
    void restoreSharedConcreteMemory();

    bool isForkingEnabled() const {
        return !m_inherited.m_forkDisabled;
    }
    void setForking(bool enable) {
        m_inherited.m_forkDisabled = !enable;
    }

    void enableForking();
    void disableForking();

    inline void setRunningExceptionEmulationCode(bool val) {
        m_inherited.m_runningExceptionEmulationCode = val;
    }

    bool testConstraints(const std::vector<klee::ref<klee::Expr>> &c, klee::ConstraintManager *newConstraints = nullptr,
                         klee::Assignment *newConcolics = nullptr);

    /** Creates new unconstrained symbolic value */
    klee::ref<klee::Expr> createSymbolicValue(const std::string &name = std::string(),
                                              klee::Expr::Width width = klee::Expr::Int32);

    std::vector<klee::ref<klee::Expr>> createSymbolicArray(const std::string &name = std::string(), unsigned size = 4,
                                                           std::string *varName = nullptr);

    /** Create a symbolic value tied to an example concrete value */
    /** If the concrete buffer is empty, creates a purely symbolic value */
    klee::ref<klee::Expr> createSymbolicValue(const std::string &name, klee::Expr::Width width,
                                              const std::vector<unsigned char> &buffer);

    template <typename T> klee::ref<klee::Expr> createSymbolicValue(const std::string &name, T val) {
        std::vector<uint8_t> concolicValue(sizeof(T));
        union {
            // XXX: assumes little endianness!
            T value;
            uint8_t concolicArray[sizeof(T)];
        };

        value = val;

        for (unsigned i = 0; i < sizeof(T); ++i) {
            concolicValue[i] = concolicArray[i];
        }
        return createSymbolicValue(name, sizeof(T) * 8, concolicValue);
    }

    std::vector<klee::ref<klee::Expr>> createSymbolicArray(const std::string &name, unsigned size,
                                                           const std::vector<unsigned char> &concreteBuffer,
                                                           std::string *varName = nullptr);

    /** Attempt to merge two states */
    bool merge(const S2EExecutionState &b);

    S2EExecutionStateTlb *getTlb() {
        return &m_tlb;
    }

    /*********************************************************/

    S2EExecutionStateRegisters *regs() {
        return &m_registers;
    }

    const S2EExecutionStateRegisters *regs() const {
        return &m_registers;
    }

    S2EExecutionStateMemory *mem() {
        return &m_memory;
    }

    template <typename T> bool readPointer(uint64_t address, T &value) {
        bool status = false;
        if (getPointerSize() == 4) {
            uint32_t pointer = 0;
            status = mem()->read(address, &pointer, sizeof(pointer));
            value = pointer;
        } else {
            if (sizeof(T) == 8) {
                uint64_t pointer = 0;
                status = mem()->read(address, &pointer, sizeof(pointer));
                value = pointer;
            }
        }
        return status;
    }

    bool writePointer(uint64_t address, uint64_t value) {
        if (getPointerSize() == 4) {
            if (value <= 0xffffffff) {
                return mem()->write(address, (uint32_t) value);
            }
        } else {
            return mem()->write(address, value);
        }
        return false;
    }

    ///////////////////////////////////////////////////////

    unsigned getPointerSize() const;
    klee::Expr::Width getPointerWidth() const {
        return getPointerSize() * CHAR_BIT;
    }

    bool disassemble(llvm::raw_ostream &os, uint64_t pc, unsigned size);
    bool disassemble(llvm::raw_ostream &os, uint64_t pc, unsigned size, unsigned pointerSize);

    bool getStaticBranchTargets(uint64_t *truePc, uint64_t *falsePc);
};

} // namespace s2e

extern "C" {
extern s2e::S2EExecutionStatePtr g_s2e_state;
}

#endif // S2E_EXECUTIONSTATE_H
