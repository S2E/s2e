///
/// Copyright (C) 2015-2017, Cyberhaven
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

#include <memory.h>
#include <vector>

#include <cpu/cpus.h>
#include <cpu/exec.h>
#include <cpu/memory.h>
#include <timer.h>

#include <cpu/cpu-common.h>
#include <cpu/i386/cpu.h>
#include <cpu/ioport.h>
#include <utils/osdep.h>

#ifdef CONFIG_SYMBEX
#include <cpu/se_libcpu.h>
#include <s2e/cpu.h>
#include <s2e/monitor.h>
#include <s2e/s2e_block.h>
#include <s2e/s2e_config.h>
#include <s2e/s2e_libcpu.h>
#include <tcg/tcg-llvm.h>
#endif

#include "hw/lapic.h"
#include "libs2e.h"
#include "s2e-kvm-vcpu.h"
#include "s2e-kvm-vm.h"
#include "s2e-kvm.h"

#ifdef CONFIG_SYMBEX
bool g_execute_always_klee = false;
#endif

namespace s2e {
namespace kvm {

std::shared_ptr<VM> VM::create(std::shared_ptr<S2EKVM> &kvm) {
    auto ret = std::shared_ptr<VM>(new VM(kvm));

    cpu_register_io(&g_io);
    tcg_exec_init(0);

    init_clocks();

    // The lapic timer runs on the vm clock, which does not advance until ticks are enabled
    cpu_enable_ticks();

#ifdef CONFIG_SYMBEX
    s2e_init_timers();

    s2e_initialize_execution(g_execute_always_klee);
    s2e_register_dirty_mask((uint64_t) get_ram_list_phys_dirty(), get_ram_list_phys_dirty_size());
    s2e_on_initialization_complete();
#endif

    return ret;
}

int VM::enableCapability(kvm_enable_cap *cap) {
    switch (cap->cap) {
        case KVM_CAP_MAX_VCPU_ID:
            printf("KVM_CAP_MAX_VCPU_ID=%d\n", (int) cap->args[0]);
            m_maxVcpuId = (int) cap->args[0];
            return 0;
        case KVM_CAP_SPLIT_IRQCHIP: {
            printf("KVM_CAP_SPLIT_IRQCHIP=%d\n", (int) cap->args[0]);
            m_split_irqchip = true;
            return 0;
        }
        default:
            printf("Enable capability not supported %d\n", cap->cap);
            errno = 1;
            return -1;
    }
}

int VM::createVirtualCPU() {
    if (m_cpu) {
        return -1;
    }

    auto vm = std::dynamic_pointer_cast<VM>(g_fdm->get(this));
    assert(vm && vm.get() == this);

    // TODO: implement this
    auto vcpu = VCPU::create(m_kvm, vm);
    if (!vcpu) {
        return -1;
    }

    m_cpu = vcpu;

    if (m_split_irqchip) {
        m_cpu->create_lapic();
    }

    return g_fdm->registerInterface(vcpu);
}

int VM::lookupIoEventFd(bool is_pio, uint64_t addr, uint64_t data, unsigned size) {
    const auto &events = is_pio ? m_ioeventfds_pio : m_ioeventfds_mmio;

    for (const auto &entry : events) {
        if (entry.addr != addr) {
            continue;
        }
        if (entry.len != 0 && entry.len != size) {
            continue;
        }
        if (entry.has_datamatch) {
            uint64_t mask = (size < 8) ? ((uint64_t) 1 << (size * 8)) - 1 : ~(uint64_t) 0;
            if ((data & mask) != (entry.datamatch & mask)) {
                continue;
            }
        }
        return entry.fd;
    }
    return -1;
}

int VM::setTSSAddress(uint64_t tss_addr) {
#ifdef SE_KVM_DEBUG_INTERFACE
    printf("Setting tss addr %#" PRIx64 " not implemented yet\n", tss_addr);
#endif
    return 0;
}

int VM::setUserMemoryRegion(kvm_userspace_memory_region *region) {
    m_cpu->request_exit_cpu_loop();

    m_cpu->lock();

    assert(!m_cpu->inKvmRun());
    m_cpu->flushTlb();
    mem_desc_unregister(region->slot);
    mem_desc_register(region);

    m_cpu->unlock();

    return 0;
}

int VM::memoryReadWrite(kvm_mem_rw *mem) {
#if !defined(CONFIG_SYMBEX_MP)
    if (!mem->is_write) {
        // Fast path for reads
        // TODO: also do it for writes
        memcpy((void *) mem->dest, (void *) mem->source, mem->length);
        return 0;
    }
#endif

    m_cpu->request_exit_cpu_loop();
    m_cpu->lock();
    cpu_host_memory_rw(mem->source, mem->dest, mem->length, mem->is_write);
    m_cpu->unlock();
    return 0;
}

int VM::registerFixedRegion(kvm_fixed_region *region) {
#ifdef CONFIG_SYMBEX_MP
    s2e_register_ram(region->name, region->host_address, region->size, region->flags & KVM_MEM_SHARED_CONCRETE);
#endif
    return 0;
}

///
/// \brief Returns the pages of a memory slot that were written since the last call
///
/// As in KVM, a bit of the log covers a page of the host. It may cover several guest
/// pages, because the engine tracks dirty memory in guest pages on all hosts.
///
int VM::getDirtyLog(kvm_dirty_log *log) {
    m_cpu->request_exit_cpu_loop();

    const MemoryDesc *r = mem_desc_get_slot(log->slot);
    const uint64_t guest_pages_per_bit = qemu_real_host_page_size() >> TARGET_PAGE_BITS;
    const uint64_t guest_pages = r->kvm.memory_size >> TARGET_PAGE_BITS;
    const uint64_t log_size = ((guest_pages + guest_pages_per_bit - 1) / guest_pages_per_bit + 7) / 8;

    if (m_kvm->exiting()) {
        // This may happen if we are called from an exit handler, e.g., if
        // plugin code called exit() from the cpu loop. We don't want
        // to deadlock in this case, so return conservatively all dirty.
        memset(log->dirty_bitmap, 0xff, log_size);
        return 0;
    }

    m_cpu->lock();

    std::vector<uint8_t> guest_log((guest_pages + 7) / 8);
    cpu_physical_memory_get_dirty_bitmap(guest_log.data(), r->ram_addr, r->kvm.memory_size, VGA_DIRTY_FLAG);

    auto host_log = (uint8_t *) log->dirty_bitmap;
    for (uint64_t page = 0; page < guest_pages; ++page) {
        if (guest_log[page / 8] & (1 << (page % 8))) {
            uint64_t bit = page / guest_pages_per_bit;
            host_log[bit / 8] |= 1 << (bit % 8);
        }
    }

    cpu_physical_memory_reset_dirty(r->ram_addr, r->ram_addr + r->kvm.memory_size - 1, VGA_DIRTY_FLAG);

    m_cpu->unlock();
    return 0;
}

int VM::setIdentityMapAddress(uint64_t *addr) {
    // XXX: fixme
    printf("setIdentityMapAddress %#" PRIx64 " not implemented yet\n", *addr);
    return 0;
}

/// Stops the cpu loop and takes the cpu lock, because reading the clock updates
/// the timer state of the cpu loop. A call made while the process exits may come
/// from the cpu loop, which already holds the lock (see getDirtyLog()).
///
/// @return true if the caller must unlock the cpu
bool VM::lock_for_clock() {
    if (!m_cpu || m_kvm->exiting()) {
        return false;
    }

    m_cpu->request_exit_cpu_loop();
    m_cpu->lock();
    return true;
}

int VM::setClock(kvm_clock_data *clock) {
    bool locked = lock_for_clock();

    cpu_set_tsc(clock->clock);

    if (locked) {
        m_cpu->unlock();
    }
    return 0;
}

int VM::getClock(kvm_clock_data *clock) {
    bool locked = lock_for_clock();

    clock->clock = cpu_get_tsc(nullptr);
    clock->flags = 0;

    if (locked) {
        m_cpu->unlock();
    }
    return 0;
}

int VM::ioEventFD(kvm_ioeventfd *event) {
#ifdef SE_KVM_DEBUG_INTERFACE
    printf("kvm_ioeventfd datamatch=%#llx addr=%#llx len=%d fd=%d flags=%#" PRIx32 "\n", event->datamatch, event->addr,
           event->len, event->fd, event->flags);
#endif

    if (event->flags & ~KVM_IOEVENTFD_VALID_FLAG_MASK) {
        errno = EINVAL;
        return -1;
    }

    if (event->flags & KVM_IOEVENTFD_FLAG_VIRTIO_CCW_NOTIFY) {
        errno = EINVAL;
        return -1;
    }

    if (event->len != 0 && event->len != 1 && event->len != 2 && event->len != 4 && event->len != 8) {
        errno = EINVAL;
        return -1;
    }

    bool is_pio = (event->flags & KVM_IOEVENTFD_FLAG_PIO) != 0;
    bool has_datamatch = (event->flags & KVM_IOEVENTFD_FLAG_DATAMATCH) != 0;
    bool is_deassign = (event->flags & KVM_IOEVENTFD_FLAG_DEASSIGN) != 0;

    auto &eventfds = is_pio ? m_ioeventfds_pio : m_ioeventfds_mmio;

    if (is_deassign) {
        for (auto it = eventfds.begin(); it != eventfds.end(); ++it) {
            if (it->addr == event->addr && it->len == event->len && it->has_datamatch == has_datamatch &&
                (!has_datamatch || it->datamatch == event->datamatch) && it->fd == event->fd) {
                eventfds.erase(it);
                return 0;
            }
        }
        errno = ENOENT;
        return -1;
    }

    IoEventFdEntry entry;
    entry.addr = event->addr;
    entry.datamatch = has_datamatch ? event->datamatch : 0;
    entry.len = event->len;
    entry.fd = event->fd;
    entry.is_pio = is_pio;
    entry.has_datamatch = has_datamatch;

    eventfds.push_back(entry);
    return 0;
}

int VM::diskReadWrite(kvm_disk_rw *d) {
#ifdef CONFIG_SYMBEX
    if (d->is_write) {
        d->count = s2e_bdrv_write(nullptr, d->sector, (uint8_t *) d->host_address, d->count);
    } else {
        d->count = s2e_bdrv_read(nullptr, d->sector, (uint8_t *) d->host_address, d->count);
    }
    return 0;
#else
    return -1;
#endif
}

int VM::deviceSnapshot(kvm_dev_snapshot *s) {
#ifdef CONFIG_SYMBEX_MP
    if (s->is_write) {
        return s2e_dev_save((void *) s->buffer, s->size);
    } else {
        return s2e_dev_restore((void *) s->buffer, s->pos, s->size);
    }
#else
    return -1;
#endif
}

int VM::setClockScalePointer(unsigned *scale) {
#ifdef CONFIG_SYMBEX
    if (!scale) {
        return -1;
    }

    g_sqi.exec.clock_scaling_factor = scale;
    return 0;
#else
    return -1;
#endif
}

int VM::handle_irq_fd(const struct kvm_irqfd *irqfd) {
    printf("Unhandled handle_irq_fd fd=%d gsi=%d flags=%#" PRIx32 "\n", irqfd->fd, irqfd->gsi, irqfd->flags);
    return 0;
}

int VM::set_gsi_routing(const kvm_irq_routing *routing) {
    m_gsi_routes.clear();
    for (uint32_t i = 0; i < routing->nr; ++i) {
        const auto &entry = routing->entries[i];
        m_gsi_routes[entry.gsi].push_back(entry);
    }
    return 0;
}

int VM::irq_line(const kvm_irq_level *level) {
    uint32_t gsi = level->irq;

    libcpu_log_mask(CPU_LOG_INT, "KVM_IRQ_LINE gsi=%d level=%d\n", gsi, level->level);

    if (!level->level) {
        return 0;
    }

    if (!m_cpu || !m_cpu->lapic()) {
        fprintf(stderr, "libs2e: KVM_IRQ_LINE gsi=%d but no LAPIC configured\n", gsi);
        return -1;
    }

    auto it = m_gsi_routes.find(gsi);
    if (it == m_gsi_routes.end()) {
        return 0;
    }

    auto lapic = m_cpu->lapic();
    for (const auto &entry : it->second) {
        if (entry.type == KVM_IRQ_ROUTING_MSI) {
            m_cpu->task_runner().run_on_thread([lapic, entry]() {
                lapic->deliver_msi(entry.u.msi.address_lo, entry.u.msi.address_hi, entry.u.msi.data);
            });
        } else {
            fprintf(stderr, "libs2e: KVM_IRQ_LINE gsi=%d unsupported routing type %d\n", gsi, entry.type);
        }
    }

    return 0;
}

int VM::sys_ioctl(int fd, int request, uint64_t arg1) {
    int ret = -1;
    switch ((uint32_t) request) {
        case KVM_CHECK_EXTENSION:
            ret = m_kvm->checkExtension(arg1);
            if (ret < 0) {
                errno = 1;
            }
            break;

        case KVM_SET_TSS_ADDR: {
            ret = setTSSAddress(arg1);
        } break;

        case KVM_CREATE_VCPU: {
            ret = createVirtualCPU();
        } break;

        case KVM_SET_USER_MEMORY_REGION: {
            ret = setUserMemoryRegion((kvm_userspace_memory_region *) arg1);
        } break;

        case KVM_SET_CLOCK: {
            ret = setClock((kvm_clock_data *) arg1);
        } break;

        case KVM_GET_CLOCK: {
            ret = getClock((kvm_clock_data *) arg1);
        } break;

        case KVM_ENABLE_CAP: {
            ret = enableCapability((kvm_enable_cap *) arg1);
        } break;

        case KVM_IOEVENTFD: {
            ret = ioEventFD((kvm_ioeventfd *) arg1);
        } break;

        case KVM_SET_IDENTITY_MAP_ADDR: {
            ret = setIdentityMapAddress((uint64_t *) arg1);
        } break;

        case KVM_GET_DIRTY_LOG: {
            ret = getDirtyLog((kvm_dirty_log *) arg1);
        } break;

        case KVM_MEM_RW: {
            ret = memoryReadWrite((kvm_mem_rw *) arg1);
        } break;

        case KVM_FORCE_EXIT: {
            m_cpu->request_exit_cpu_loop();
            ret = 0;
        } break;

        case KVM_MEM_REGISTER_FIXED_REGION: {
            ret = registerFixedRegion((kvm_fixed_region *) arg1);
        } break;

        case KVM_DISK_RW: {
            ret = diskReadWrite((kvm_disk_rw *) arg1);
        } break;

        case KVM_DEV_SNAPSHOT: {
            ret = deviceSnapshot((kvm_dev_snapshot *) arg1);
        } break;

        case KVM_SET_CLOCK_SCALE: {
            ret = setClockScalePointer((unsigned *) arg1);
        } break;

        case KVM_IRQFD: {
            ret = handle_irq_fd((const struct kvm_irqfd *) arg1);
        } break;

        case KVM_SET_GSI_ROUTING: {
            ret = set_gsi_routing((const kvm_irq_routing *) arg1);
        } break;

        case KVM_IRQ_LINE: {
            // Queue the interrupt first, a halted cpu must find it when it wakes up
            ret = irq_line((const kvm_irq_level *) arg1);
            m_cpu->request_exit_cpu_loop();
        } break;

        case KVM_CREATE_IRQCHIP: {
            printf("Not implemented KVM_CREATE_IRQCHIP\n");
            ret = 0;
        } break;

        default: {
            fprintf(stderr, "libs2e: unknown KVM VM IOCTL %x\n", request);
            exit(-1);
        }
    }

    return ret;
}
} // namespace kvm
} // namespace s2e
