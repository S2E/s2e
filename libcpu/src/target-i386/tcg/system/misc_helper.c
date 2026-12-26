/*
 *  x86 misc helpers - system code
 *
 *  Copyright (c) 2003 Fabrice Bellard
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, see <http://www.gnu.org/licenses/>.
 */

/* S2E: the include block is replaced, see s2e/target-deps.h. */
#include "s2e/target-deps.h"

#include "../helper-tcg.h"

/* S2E: the port I/O helpers are in s2e/x86-helpers.c. */

target_ulong helper_read_cr8(CPUX86State *env) {
    if (!(env->hflags2 & HF2_VINTR_MASK)) {
        return cpu_get_apic_tpr(env_archcpu(env)->apic_state);
    } else {
        return env->int_ctl & V_TPR_MASK;
    }
}

void helper_write_crN(CPUX86State *env, int reg, target_ulong t0) {
    switch (reg) {
        case 0:
            /*
             * If we reach this point, the CR0 write intercept is disabled.
             * But we could still exit if the hypervisor has requested the selective
             * intercept for bits other than TS and MP
             */
            if (cpu_svm_has_intercept(env, SVM_EXIT_CR0_SEL_WRITE) &&
                ((env->cr[0] ^ t0) & ~(CR0_TS_MASK | CR0_MP_MASK))) {
                cpu_vmexit(env, SVM_EXIT_CR0_SEL_WRITE, 0, GETPC());
            }
            cpu_x86_update_cr0(env, t0);
            break;
        case 3:
            if ((env->efer & MSR_EFER_LMA) && (t0 & ((~0ULL) << env_archcpu(env)->phys_bits))) {
                cpu_vmexit(env, SVM_EXIT_ERR, 0, GETPC());
            }
            if (!(env->efer & MSR_EFER_LMA)) {
                t0 &= 0xffffffffUL;
            }
            cpu_x86_update_cr3(env, t0);
            break;
        case 4:
            if (t0 & cr4_reserved_bits(env)) {
                cpu_vmexit(env, SVM_EXIT_ERR, 0, GETPC());
            }
            if (((t0 ^ env->cr[4]) & CR4_LA57_MASK) && (env->hflags & HF_CS64_MASK)) {
                raise_exception_ra(env, EXCP0D_GPF, GETPC());
            }
            cpu_x86_update_cr4(env, t0);
            break;
        case 8:
            if (!(env->hflags2 & HF2_VINTR_MASK)) {
                bql_lock();
                cpu_set_apic_tpr(env_archcpu(env)->apic_state, t0);
                bql_unlock();
                /* S2E: the KVM client may now have an interrupt to inject. It can only
                   do so after the CPU loop exits. */
                cpu_exit(env_cpu(env));
            }
            env->int_ctl = (env->int_ctl & ~V_TPR_MASK) | (t0 & V_TPR_MASK);

            CPUState *cs = env_cpu(env);
            if (ctl_has_irq(env)) {
                cpu_interrupt(cs, CPU_INTERRUPT_VIRQ);
            } else {
                cpu_reset_interrupt(cs, CPU_INTERRUPT_VIRQ);
            }
            break;
        default:
            env->cr[reg] = t0;
            break;
    }
}

/* S2E: the body of upstream's helper_wrmsr(). libs2e also writes MSRs, through
   helper_wrmsr_v(). Returns false if the write must raise #GP. */
static bool se_wrmsr(CPUX86State *env, uint32_t msr, uint64_t val) {
    CPUState *cs = env_cpu(env);

    switch (msr) {
        case MSR_IA32_SYSENTER_CS:
            env->sysenter_cs = val & 0xffff;
            break;
        case MSR_IA32_SYSENTER_ESP:
            env->sysenter_esp = val;
            break;
        case MSR_IA32_SYSENTER_EIP:
            env->sysenter_eip = val;
            break;
        case MSR_IA32_APICBASE: {
            int ret;

            if (val & MSR_IA32_APICBASE_RESERVED) {
                goto error;
            }

            ret = cpu_set_apic_base(env_archcpu(env)->apic_state, val);
            if (ret < 0) {
                goto error;
            }
            break;
        }
        case MSR_EFER: {
            uint64_t update_mask;

            update_mask = 0;
            if (env->features[FEAT_8000_0001_EDX] & CPUID_EXT2_SYSCALL) {
                update_mask |= MSR_EFER_SCE;
            }
            if (env->features[FEAT_8000_0001_EDX] & CPUID_EXT2_LM) {
                update_mask |= MSR_EFER_LME;
            }
            if (env->features[FEAT_8000_0001_EDX] & CPUID_EXT2_FFXSR) {
                update_mask |= MSR_EFER_FFXSR;
            }
            if (env->features[FEAT_8000_0001_EDX] & CPUID_EXT2_NX) {
                update_mask |= MSR_EFER_NXE;
            }
            if (env->features[FEAT_8000_0001_ECX] & CPUID_EXT3_SVM) {
                update_mask |= MSR_EFER_SVME;
            }
            if (env->features[FEAT_8000_0001_EDX] & CPUID_EXT2_FFXSR) {
                update_mask |= MSR_EFER_FFXSR;
            }
            cpu_load_efer(env, (env->efer & ~update_mask) | (val & update_mask));
        } break;
        case MSR_STAR:
            env->star = val;
            break;
        case MSR_PAT:
            env->pat = val;
            break;
        case MSR_IA32_PKRS:
            if (val & 0xFFFFFFFF00000000ull) {
                goto error;
            }
            env->pkrs = val;
            tlb_flush(cs);
            break;
        case MSR_VM_HSAVE_PA:
            if (val & (0xfff | ((~0ULL) << env_archcpu(env)->phys_bits))) {
                goto error;
            }
            env->vm_hsave = val;
            break;
#ifdef TARGET_X86_64
        case MSR_LSTAR:
            env->lstar = val;
            break;
        case MSR_CSTAR:
            env->cstar = val;
            break;
        case MSR_FMASK:
            env->fmask = val;
            break;
        case MSR_FSBASE:
            env->segs[R_FS].base = val;
            break;
        case MSR_GSBASE:
            env->segs[R_GS].base = val;
            break;
        case MSR_KERNELGSBASE:
            env->kernelgsbase = val;
            break;
#endif
        case MSR_MTRRphysBase(0):
        case MSR_MTRRphysBase(1):
        case MSR_MTRRphysBase(2):
        case MSR_MTRRphysBase(3):
        case MSR_MTRRphysBase(4):
        case MSR_MTRRphysBase(5):
        case MSR_MTRRphysBase(6):
        case MSR_MTRRphysBase(7):
            env->mtrr_var[(msr - MSR_MTRRphysBase(0)) / 2].base = val;
            break;
        case MSR_MTRRphysMask(0):
        case MSR_MTRRphysMask(1):
        case MSR_MTRRphysMask(2):
        case MSR_MTRRphysMask(3):
        case MSR_MTRRphysMask(4):
        case MSR_MTRRphysMask(5):
        case MSR_MTRRphysMask(6):
        case MSR_MTRRphysMask(7):
            env->mtrr_var[(msr - MSR_MTRRphysMask(0)) / 2].mask = val;
            break;
        case MSR_MTRRfix64K_00000:
            env->mtrr_fixed[msr - MSR_MTRRfix64K_00000] = val;
            break;
        case MSR_MTRRfix16K_80000:
        case MSR_MTRRfix16K_A0000:
            env->mtrr_fixed[msr - MSR_MTRRfix16K_80000 + 1] = val;
            break;
        case MSR_MTRRfix4K_C0000:
        case MSR_MTRRfix4K_C8000:
        case MSR_MTRRfix4K_D0000:
        case MSR_MTRRfix4K_D8000:
        case MSR_MTRRfix4K_E0000:
        case MSR_MTRRfix4K_E8000:
        case MSR_MTRRfix4K_F0000:
        case MSR_MTRRfix4K_F8000:
            env->mtrr_fixed[msr - MSR_MTRRfix4K_C0000 + 3] = val;
            break;
        case MSR_MTRRdefType:
            env->mtrr_deftype = val;
            break;
        case MSR_MCG_STATUS:
            env->mcg_status = val;
            break;
        case MSR_MCG_CTL:
            if ((env->mcg_cap & MCG_CTL_P) && (val == 0 || val == ~(uint64_t) 0)) {
                env->mcg_ctl = val;
            }
            break;
        case MSR_TSC_AUX:
            env->tsc_aux = val;
            break;
        case MSR_IA32_MISC_ENABLE:
            env->msr_ia32_misc_enable = val;
            break;
        case MSR_IA32_BNDCFGS:
            /* FIXME: #GP if reserved bits are set.  */
            /* FIXME: Extend highest implemented bit of linear address.  */
            env->msr_bndcfgs = val;
            cpu_sync_bndcs_hflags(env);
            break;
        case MSR_APIC_START ... MSR_APIC_END: {
            int ret;
            int index = msr - MSR_APIC_START;

            bql_lock();
            ret = apic_msr_write(env_archcpu(env)->apic_state, index, val);
            bql_unlock();
            if (ret < 0) {
                goto error;
            }

            break;
        }
        default:
            if (msr >= MSR_MC0_CTL && msr < MSR_MC0_CTL + (4 * env->mcg_cap & 0xff)) {
                uint32_t offset = msr - MSR_MC0_CTL;
                if ((offset & 0x3) != 0 || (val == 0 || val == ~(uint64_t) 0)) {
                    env->mce_banks[offset] = val;
                }
                break;
            }
            /* XXX: exception? */
            break;
    }
    return true;
error:
    return false;
}

void helper_wrmsr(CPUX86State *env) {
    uint64_t val;

    cpu_svm_check_intercept_param(env, SVM_EXIT_MSR, 1, GETPC());

    val = ((uint32_t) env->regs[R_EAX]) | ((uint64_t) ((uint32_t) env->regs[R_EDX]) << 32);

    if (!se_wrmsr(env, env->regs[R_ECX], val)) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, GETPC());
    }
}

#ifndef SYMBEX_LLVM_LIB
/* S2E: writes an MSR for libs2e, which ignores invalid values. */
void helper_wrmsr_v(target_ulong index, uint64_t val) {
    extern CPUX86State *env;

    se_wrmsr(env, index, val);
}
#endif

/* S2E: the body of upstream's helper_rdmsr(), see se_wrmsr(). */
static bool se_rdmsr(CPUX86State *env, uint32_t msr, uint64_t *pval) {
    X86CPU *x86_cpu = env_archcpu(env);
    uint64_t val;

    switch (msr) {
        case MSR_IA32_SYSENTER_CS:
            val = env->sysenter_cs;
            break;
        case MSR_IA32_SYSENTER_ESP:
            val = env->sysenter_esp;
            break;
        case MSR_IA32_SYSENTER_EIP:
            val = env->sysenter_eip;
            break;
        case MSR_IA32_APICBASE:
            val = cpu_get_apic_base(env_archcpu(env)->apic_state);
            break;
        case MSR_EFER:
            val = env->efer;
            break;
        case MSR_STAR:
            val = env->star;
            break;
        case MSR_PAT:
            val = env->pat;
            break;
        case MSR_IA32_PKRS:
            val = env->pkrs;
            break;
        case MSR_VM_HSAVE_PA:
            val = env->vm_hsave;
            break;
        case MSR_IA32_PERF_STATUS:
            /* tsc_increment_by_tick */
            val = 1000ULL;
            /* CPU multiplier */
            val |= (((uint64_t) 4ULL) << 40);
            break;
#ifdef TARGET_X86_64
        case MSR_LSTAR:
            val = env->lstar;
            break;
        case MSR_CSTAR:
            val = env->cstar;
            break;
        case MSR_FMASK:
            val = env->fmask;
            break;
        case MSR_FSBASE:
            val = env->segs[R_FS].base;
            break;
        case MSR_GSBASE:
            val = env->segs[R_GS].base;
            break;
        case MSR_KERNELGSBASE:
            val = env->kernelgsbase;
            break;
        case MSR_TSC_AUX:
            val = env->tsc_aux;
            break;
#endif
        case MSR_SMI_COUNT:
            val = env->msr_smi_count;
            break;
        case MSR_MTRRphysBase(0):
        case MSR_MTRRphysBase(1):
        case MSR_MTRRphysBase(2):
        case MSR_MTRRphysBase(3):
        case MSR_MTRRphysBase(4):
        case MSR_MTRRphysBase(5):
        case MSR_MTRRphysBase(6):
        case MSR_MTRRphysBase(7):
            val = env->mtrr_var[(msr - MSR_MTRRphysBase(0)) / 2].base;
            break;
        case MSR_MTRRphysMask(0):
        case MSR_MTRRphysMask(1):
        case MSR_MTRRphysMask(2):
        case MSR_MTRRphysMask(3):
        case MSR_MTRRphysMask(4):
        case MSR_MTRRphysMask(5):
        case MSR_MTRRphysMask(6):
        case MSR_MTRRphysMask(7):
            val = env->mtrr_var[(msr - MSR_MTRRphysMask(0)) / 2].mask;
            break;
        case MSR_MTRRfix64K_00000:
            val = env->mtrr_fixed[0];
            break;
        case MSR_MTRRfix16K_80000:
        case MSR_MTRRfix16K_A0000:
            val = env->mtrr_fixed[msr - MSR_MTRRfix16K_80000 + 1];
            break;
        case MSR_MTRRfix4K_C0000:
        case MSR_MTRRfix4K_C8000:
        case MSR_MTRRfix4K_D0000:
        case MSR_MTRRfix4K_D8000:
        case MSR_MTRRfix4K_E0000:
        case MSR_MTRRfix4K_E8000:
        case MSR_MTRRfix4K_F0000:
        case MSR_MTRRfix4K_F8000:
            val = env->mtrr_fixed[msr - MSR_MTRRfix4K_C0000 + 3];
            break;
        case MSR_MTRRdefType:
            val = env->mtrr_deftype;
            break;
        case MSR_MTRRcap:
            if (env->features[FEAT_1_EDX] & CPUID_MTRR) {
                val = MSR_MTRRcap_VCNT | MSR_MTRRcap_FIXRANGE_SUPPORT | MSR_MTRRcap_WC_SUPPORTED;
            } else {
                /* XXX: exception? */
                val = 0;
            }
            break;
        case MSR_MCG_CAP:
            val = env->mcg_cap;
            break;
        case MSR_MCG_CTL:
            if (env->mcg_cap & MCG_CTL_P) {
                val = env->mcg_ctl;
            } else {
                val = 0;
            }
            break;
        case MSR_MCG_STATUS:
            val = env->mcg_status;
            break;
        case MSR_IA32_MISC_ENABLE:
            val = env->msr_ia32_misc_enable;
            break;
        case MSR_IA32_BNDCFGS:
            val = env->msr_bndcfgs;
            break;
        case MSR_IA32_UCODE_REV:
            val = x86_cpu->ucode_rev;
            break;
        case MSR_CORE_THREAD_COUNT: {
            val = cpu_x86_get_msr_core_thread_count(x86_cpu);
            break;
        }
        case MSR_APIC_START ... MSR_APIC_END: {
            int ret;
            int index = msr - MSR_APIC_START;

            bql_lock();
            ret = apic_msr_read(x86_cpu->apic_state, index, &val);
            bql_unlock();
            if (ret < 0) {
                return false;
            }

            break;
        }
        default:
            if (msr >= MSR_MC0_CTL && msr < MSR_MC0_CTL + (4 * env->mcg_cap & 0xff)) {
                uint32_t offset = msr - MSR_MC0_CTL;
                val = env->mce_banks[offset];
                break;
            }
            /* XXX: exception? */
            val = 0;
            break;
    }
    *pval = val;
    return true;
}

void helper_rdmsr(CPUX86State *env) {
    uint64_t val;

    cpu_svm_check_intercept_param(env, SVM_EXIT_MSR, 0, GETPC());

    if (!se_rdmsr(env, env->regs[R_ECX], &val)) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, GETPC());
    }
    env->regs[R_EAX] = (uint32_t) (val);
    env->regs[R_EDX] = (uint32_t) (val >> 32);
}

#ifndef SYMBEX_LLVM_LIB
/* S2E: reads an MSR for libs2e. Returns 0 if the read would raise #GP. */
uint64_t helper_rdmsr_v(uint64_t index) {
    extern CPUX86State *env;
    uint64_t val;

    return se_rdmsr(env, index, &val) ? val : 0;
}
#endif

void helper_flush_page(CPUX86State *env, target_ulong addr) {
    tlb_flush_page(env_cpu(env), addr);
}

G_NORETURN void helper_hlt(CPUX86State *env) {
    CPUState *cs = env_cpu(env);

    do_end_instruction(env);

    /*
     * S2E: a delayed #DB (see breakpoint_handler()) is raised right after this
     * instruction, and a debug exception resumes a halted processor, so the CPU
     * does not halt. Halting could leave the #DB pending while the CPU waits for
     * an interrupt that never comes.
     */
    if (env->delayed_db) {
        cs->exception_index = -1;
        cpu_loop_exit(cs);
    }

    cs->halted = 1;
    cs->exception_index = EXCP_HLT;
    cpu_loop_exit(cs);
}

void helper_monitor(CPUX86State *env, target_ulong ptr) {
    if ((uint32_t) env->regs[R_ECX] != 0) {
        raise_exception_ra(env, EXCP0D_GPF, GETPC());
    }
    /* XXX: store address? */
    cpu_svm_check_intercept_param(env, SVM_EXIT_MONITOR, 0, GETPC());
}

G_NORETURN void helper_mwait(CPUX86State *env, int next_eip_addend) {
    CPUState *cs = env_cpu(env);

    if ((uint32_t) env->regs[R_ECX] != 0) {
        raise_exception_ra(env, EXCP0D_GPF, GETPC());
    }
    cpu_svm_check_intercept_param(env, SVM_EXIT_MWAIT, 0, GETPC());
    env->eip += next_eip_addend;

    /* XXX: not complete but not completely erroneous */
    if (cs->cpu_index != 0 || CPU_NEXT(cs) != NULL) {
        helper_pause(env);
    } else {
        helper_hlt(env);
    }
}
