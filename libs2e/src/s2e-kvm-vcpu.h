///
/// Copyright (C) 2019, Cyberhaven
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

#ifndef S2E_KVM_VCPU_H

#define S2E_KVM_VCPU_H

#include <cpu/kvm.h>
#include <inttypes.h>

#include <atomic>
#include <coroutine.h>
#include <cpu/i386/cpu.h>
#include <fsigc++/fsigc++.h>

#include "s2e-kvm-vm.h"
#include "s2e-kvm.h"

#include "FileDescriptorManager.h"
#include "host_timer.h"
#include "hw/vapic.h"
#include "syscalls.h"
#include "task_runner.h"

namespace s2e {
namespace kvm {

class LocalApic;

// TODO: remove this global var
extern kvm_run *g_kvm_vcpu_buffer;

/// Sets the exit reason of KVM_RUN from the cpu coroutine.
/// Aborts if it would overwrite an exit reason that the kvm client did not see yet.
void set_exit_reason(int reason);

class VCPU : public IFile {
private:
    std::shared_ptr<S2EKVM> m_kvm;
    std::shared_ptr<VM> m_vm;
    std::shared_ptr<LocalApic> m_lapic;

    TaskRunner m_task_runner;

    int m_fd = -1;

    CPUX86State *m_env = nullptr;

    unsigned m_sigmask_size = 0;

    union s2e_kvm_sigmask_t {
        sigset_t sigset;
        uint8_t bytes[32];
    } m_sigmask = {};

    pthread_mutex_t m_cpuLock;
    pthread_t m_cpuThread;
    bool m_cpuThreadInited = false;

    kvm_run *m_cpuBuffer = nullptr;
    Coroutine *m_coroutine = nullptr;

    // Indicates that the cpu loop returned with a coroutine switch.
    // This happens when an instruction had to suspend its execution
    // to let the kvm client handle the operation (e.g., mmio, snapshot, etc.).
    bool m_handlingKvmCallback = false;

    // Indicates that the cpu loop is handling a device state snaphsot load/save.
    // This implies that g_handling_kvm_cb is 1.
    bool m_handlingDeviceState = false;

    // Indicates that the engine is between begin_state_switch and end_state_switch.
    bool m_switching_state = false;

    // Indicates that the kvm client is handling KVM_EXIT_SWITCH_STATE. It holds its
    // global lock and waits for the next step.
    bool m_client_switching_state = false;

    bool m_cpuStateIsPrecise = true;

    // XXX: do we need this? Looks unused
    bool m_signalPending = false;

    VirtualApic m_vapic;

    volatile bool m_inKvmRun = false;

    // Lets a halted cpu sleep in KVM_RUN until something needs its attention.
    // This is an eventfd because the kvm client may kick the cpu from a signal handler.
    // macOS has no eventfd, these are the two ends of a pipe there.
    int m_halt_fd = -1;
    int m_halt_write_fd = -1;

    // Set while the cpu sleeps on m_halt_fd, so that exit requests only pay
    // for a wake up when there is someone to wake up.
    std::atomic<bool> m_halt_waiting = false;

    // Set by exit requests, so that the cpu does not go to sleep when a request
    // came in after it left the cpu loop.
    std::atomic<bool> m_exit_requested = false;

    // Set when m_exit_deadline may be out of date: a libcpu clock reported that its
    // next deadline may have changed, or the exit timer expired. The helper thread
    // of the exit timer sets it too.
    std::atomic<bool> m_exit_deadline_stale = true;

    // The host time of the next libcpu timer deadline, from the last call to arm_exit_timer.
    // Computing it reads up to four host clocks. The cpu loop can exit and resume
    // tens of thousands of times per second during symbolic execution, so it reuses
    // this value until m_exit_deadline_stale is set.
    int64_t m_exit_deadline = HostTimer::NO_DEADLINE;

    // Ends the cpu loop when the next libcpu timer is due. libcpu timers have no
    // host timer of their own, they only run between two calls to cpu_x86_exec.
    HostTimer m_exit_timer;

    // Set while coroutineFcn is inside cpu_x86_exec, including while the coroutine
    // waits for the kvm client to handle an exit. The exit timer is armed only then.
    bool m_in_cpu_loop = false;

    fsigc::connection m_onExit;

    static void setCpuSegment(SegmentCache *libcpu_seg, const kvm_segment *kvm_seg);
    static void getCpuSegment(kvm_segment *kvm_seg, const SegmentCache *libcpu_seg);
    static void get8086Segment(kvm_segment *kvm_seg, const SegmentCache *libcpu_seg);

    /// Sets the rounding and denormal settings of the FPU and SSE units from
    /// their control words, as the FLDCW and LDMXCSR instructions do.
    void updateFloatStatus(uint32_t fpuc, uint32_t mxcsr);

    /// \return MXCSR with the exception flags of the last SSE instructions
    uint32_t getMXCSR();

    static void coroutineFcn(void *opaque);

    int initCpuLock(void);

    VCPU(std::shared_ptr<S2EKVM> &kvm, std::shared_ptr<VM> &vm, kvm_run *buffer);

    int getClock(kvm_clock_data *clock);
    int setCPUID2(kvm_cpuid2 *cpuid);

    // Defines which signals are blocked during execution of kvm.
    int setSignalMask(kvm_signal_mask *mask);

    ///
    /// \brief s2e_kvm_vcpu_set_regs set the general purpose registers of the CPU
    ///
    /// libcpu does not track register the program counter and eflags state precisely,
    /// in order to speed up execution. More precisely, it will not update these registers
    /// after each instruction is executed. This has important implications for KVM clients.
    /// When guest code executes an instruction that causes a VM exit (e.g., memory access
    /// to a device), the following happens:
    ///
    /// 1. libcpu suspends the current translation block and calls the I/O handler in libs2e
    /// 2. Functions in s2e-kvm-io.c trigger a coroutine switch to s2e_kvm_vcpu_run,
    ///    which returns to the KVM client
    /// 3. The KVM client handles the I/O emulation
    /// 4. The KVM client re-enters s2e_kvm_vcpu_run, which switches back to the coroutine
    ///    interrupted in step 2.
    /// 5. Execution of the translation block resumes
    ///
    /// During step 3, I/O emulation may want to access the guest cpu register state using
    /// the corresponding KVM APIs. In vanilla KVM, these APIs expect the CPU state to be
    /// fully consistent. However, this consistency is broken in libs2e because of how CPU
    /// emulation works (see explanation above). Luckily, this situation does not usually
    /// happen in practice, as the KVM client reads the CPU state when it is in sync.
    /// This function nevertheless checks for this and prints a warning.
    ///
    /// Same remarks apply for register setters, which may corrupt CPU state if called
    /// at a time where the CPU state is not properly committed.
    ///
    /// In principle, fixing this issue would require calling cpu_restore_state at every
    /// exit point.
    ///
    int setRegisters(kvm_regs *regs);

    int setFPU(kvm_fpu *fpu);
    int setXSAVE(kvm_xsave *xsave);
    int setDebugRegs(kvm_debugregs *dregs);
    int setXCRS(const kvm_xcrs *xcrs);
    int setSystemRegisters(kvm_sregs *sregs);
    int setMSRs(kvm_msrs *msrs);
    int setMPState(kvm_mp_state *mp);

    int getRegisters(kvm_regs *regs);
    int getFPU(kvm_fpu *fpu);
    int getXSAVE(kvm_xsave *xsave);
    int getDebugRegs(kvm_debugregs *dregs);
    int getXCRS(kvm_xcrs *xcrs);
    int getSystemRegisters(kvm_sregs *sregs);
    int getMSRs(kvm_msrs *msrs);
    int getMPState(kvm_mp_state *mp);

    void check_registers(const kvm_regs *regs) const;
    void check_system_registers(const kvm_sregs *sregs);
    void check_debug_registers(const kvm_debugregs *dregs) const;
    void check_xcrs(const kvm_xcrs *xcrs) const;
    int set_device_state_msrs(const kvm_msrs *msrs);

    int interrupt_exiting_process();
    bool ready_for_interrupt_injection() const;
    int run(int vcpu_fd);
    void run_state_switch_step(unsigned step);
    int continue_state_switch();
    void init_halt_fd();
    void close_halt_fd(int fd, int write_fd);
    void wait_while_halted(int64_t delay);
    void arm_exit_timer();
    static void on_clock_notify(void *opaque);
    int interrupt(kvm_interrupt *interrupt);
    int nmi();

    void requestProcessExit(int code);

    virtual int sys_ioctl(int fd, int request, uint64_t arg1);
    virtual void *sys_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t offset);

public:
    virtual ~VCPU();

    static std::shared_ptr<VCPU> create(std::shared_ptr<S2EKVM> &kvm, std::shared_ptr<VM> &vm);
    static VCPU *current();

    void create_lapic();

    /// These use the in-kernel lapic when there is one and fall back
    /// to the state provided by the kvm client otherwise.
    uint8_t get_tpr() const;
    void set_tpr(uint8_t val);
    uint64_t get_apic_base() const;
    void set_apic_base(uint64_t val);

    void lock();
    void unlock();

    /// The kvm client handles all the steps between these two calls atomically.
    /// Flushing the disk and saving or restoring the device state are steps,
    /// they must be between these two calls.
    void begin_state_switch();
    void end_state_switch();

    void flushDisk(void);
    void saveDeviceState(void);
    void restoreDeviceState(void);
    void cloneProcess(void);
    void interrupt(int mask, bool reset);
    void request_exit_cpu_loop();

    std::shared_ptr<LocalApic> lapic() const {
        return m_lapic;
    }

    inline bool inKvmRun() const {
        return m_inKvmRun;
    }

    VirtualApic &vapic() {
        return m_vapic;
    }
    const VirtualApic &vapic() const {
        return m_vapic;
    }

    TaskRunner &task_runner() {
        return m_task_runner;
    }

    void flushTlb();
};
} // namespace kvm
} // namespace s2e

#endif
