# PS5-14.22-Research

Static disassembly notes, kernel/hypervisor interface mapping, SBL/KDF string offset references, SLB2/PUP container structure notes, and emulation/logging milestones for PlayStation 5 System Software **14.22** (KernelKatio).

> **Disclaimer:** This repository contains independent security research and structural documentation for educational and defensive analysis purposes only. No proprietary Sony binaries, kernel dumps, hypervisor images, firmware update files, or cryptographic keys are distributed in this repository.

---

## 1. Environment & Analyzed Artifacts (Local Reference)

Analysis was conducted on PlayStation 5 Firmware **14.22** reference files in **iSH** (Alpine Linux) on iOS (`base VA: 0xffffffff80200000`, target reference `192.168.2.57`, Python 3.11, `objdump` / `binutils` / Unicorn):

* **Kernel Dump (`KD_14.22.elf`):** ~45.4–47.7 MB ELF64 little-endian dump (`class=2`, `enc=1`, `phoff=0x40`, `phnum=0`)
* **Hypervisor Image (`hypervisor_14.22.elf`):** ~475 KB image
* **Container Header Slice (`pup_head_1m.bin`):** 1 MiB (`1,048,576` bytes) prefix from `/data/safe.PS5UPDATE.PUP` (~1.18 GB)
* **Search & Logging Tools:** `/root/search_1422.py`, `log_katio.py` / `KernelKatio_DevLog_2.txt`

---

## 2. Early Architecture, Protection, Control-Flow & Synchronization

* **Early Architecture Notes:** AMD64 SVM initialization, core synchronization, and hypervisor format parser references across `KD_14.22.elf` and `hypervisor_14.22.elf`.
* **Stack Canary:** Anchor at `0xffffffff83b5c310` (saved at `-0x30(%rbp)`), error handler at `0xffffffff80909b60`, diagnostic string `'stack overflow detected; backtrace may be corrupted'` at `0xffffffff815c8d20` (`file_off=0x13c8d20`).
* **Kernel CFI Checks:** Indirect call target validation via `ror $0x3` and `cmp $0x3b` against `0xffffffff80468aa8`, routing violations through `0xffffffff81d0ddc0` into `0xffffffff80658740`.
* **Hypervisor Memory Protection Notes:** References to execute-only (`MAP_FLAG_RESERVED_FOR_XO`), shadow stack concepts, and read-only segment permission diagnostics (`[WARN] RO segment permission change failed with %d, %p+0x%lx`).
* **Locking & Fault Paths:** Lock/unlock helpers around `0xffffffff806cf8d0` and `0xffffffff806cfe70`; formatted error/panic reporting via `0xffffffff80ec8050` followed by `ud2`.

---

## 3. VMMCALL Interface & Spinlock Wrappers (`0xffffffff80e42a30..0xffffffff80e42bf0`)

Kernel-to-hypervisor transition stubs (`vmmcall`, opcode `0x0f 0x01 0xd9`) and synchronization helpers are located in `0xffffffff80e42a30..0xffffffff80e42bf0` (`file_off=0xc42a30..0xc42bf0`):

| Virtual Address | File Offset | ID / Function | Observed Register & Control-Flow Behavior |
| :--- | :--- | :--- | :--- |
| `0xffffffff80e42a30` | `0xc42a30` | `0x4` (`vmmcall`) | Sets `%eax = 0x4`, executes `0f 01 d9`, returns |
| `0xffffffff80e42a40` | `0xc42a40` | `0x1f` (`vmmcall`) | Sets `%eax = 0x1f`, executes `0f 01 d9`, returns |
| `0xffffffff80e42a50` | `0xc42a50` | `0x5` (`vmmcall`) | Sets `%eax = 0x5`, executes `0f 01 d9`, returns |
| `0xffffffff80e42a60` | `0xc42a60` | Lock Acquire | Locks `0xffffffff8402c250` (`0xffffffff806cf8d0`), acquires spinlock `0xffffffff8402c290` via `lock cmpxchg` (`pause` loop), records `%gs:0x0` in `0xffffffff8402c298` |
| `0xffffffff80e42ab0` | `0xc42ab0` | Lock Release | Clears `0xffffffff8402c298 = 0` and `0xffffffff8402c290 = 0`, releases `0xffffffff8402c250` via tail jump to `0xffffffff806cfe70` |
| `0xffffffff80e42ae0` | `0xc42ae0` | `0xa` (Retry Loop) | Counter `%ebx = 0xfffe7960` (100,000 iterations), invokes `vmmcall` with `%eax = 0xa`, logs non-zero status via `0xffffffff80677500` (`%edi = 0xa`), returns `0` or `-1` |
| `0xffffffff80e42b20` | `0xc42b20` | `0xb` (`vmmcall`) | Reads pointers `(%rdi)`, `(%rsi)`, `(%rdx)`, calls `0xffffffff80e27870` (`0x8000`, `0x184`), sets `%eax = 0xb`, `%rcx = %r13`, `%rdx = -0x30(%rbp)`, writes back `%rbx`, `%rcx`, `%rdx` |
| `0xffffffff80e42ba0` | `0xc42ba0` | `0x6` (`vmmcall`) | Sets `%rbx = %rdi`, `%rcx = %rsi`, `%eax = 0x6`, stores `%rdx -> (%r9)` and `%ecx -> (%r8)` |
| `0xffffffff80e42bc0` | `0xc42bc0` | `0x7` (`vmmcall`) | Passes 32-bit `%ebx = %edi` with `%eax = 0x7` to `vmmcall` |
| `0xffffffff80e42be0` | `0xc42be0` | `0x8` (`vmmcall`) | Passes `%ebx = %edi` and `%ecx = %esi` with `%eax = 0x8` to `vmmcall` |

### Caller Clusters
* **CPU / MSR State Callers:**
  * `0xffffffff808f1225`: Sets `0x590(%r14)=1`, calls `0xffffffff80e42a30` (`VMMCALL 0x4`), resolves value via `%gs:0x34` and `0xffffffff80a4ccd0`, writes after `shr %al` via `wrmsr` to `MSR 0xc0000103`, sets `%gs:0x878 = 1`.
  * `0xffffffff80a2d4ab`: Checks `%gs:0x7b0` against indirect call (`ror $0x3` range check `<= 0x17`), calls `0xffffffff80e42a40` (`VMMCALL 0x1f`), and sets flag bit in `0xffffffff83f4ed38` (`shlx %rbx`) when bit `0x8` is set in `0xffffffff83cb7cd0`.
  * `0xffffffff80c1cd14`: Computes addresses with `0xffff800000000000`, `shr $0xe`, `16-KB` alignment (`add $0x3fff` / `and $0xffffffffffffc000`), updates globals (`0xffffffff83df5530`, `0xffffffff83e08a80`), and calls `0xffffffff80e42a40` (`VMMCALL 0x1f`) ahead of stack canary check (`0xffffffff83b5c310`).
* **Structure / Mapping Callers (`0xffffffff80701xxx..0xffffffff80705xxx`):** Includes `0xffffffff80701ad7` and `0xffffffff80705805`, linking `VMMCALL` `0x7`, `0x8`, and `0xa` to `0x6088`-stride table structures.

---

## 4. IOMMU, Table & Bitmap Routines (`0xffffffff80701xxx..0xffffffff80706xxx`)

* **`0xffffffff807053a0..0xffffffff80705972` (`iommu_add_device_table_entry`):**
  * Identified via `'iommu_add_device_table_entry: device_id:%04x dev:%d func:%d %s\n'` at `0xffffffff815bc7c3` (`file_off=0x13bc7c3`).
  * `0xffffffff807053a0..0xffffffff80705428`: `0x58`-byte frame, canary saved from `0xffffffff83b5c310` to `-0x30(%rbp)`, locks `0xa8(%rdi)` (`%r15`) via `0xffffffff806cf8d0`, scans `0xc0(%r13)` entries at stride `0x6088` starting `0xc8(%r13)` on `0x60ea(%r13,%rbx,1) == %cx`.
  * `0xffffffff80705429..0xffffffff8070552f`: Calls `0xffffffff804bb9f0`, checks function pointer via `ror $0x3` against `0x3b` (CFI range check), executes indirect calls (`*%r12` with `%edx = 0xd`, `*%r15` with `%edx = 0xe`).
  * `0xffffffff80705530..0xffffffff807055f6`: Allocates `16 KB` (`0x4000`, alignment `0x4000`) via `0xffffffff80e34990`, zeroes `0x800` QWORDs (`16,384` bytes), allocates `0x1818` bytes via `0xffffffff80e34bd0` to `-0x70(%rbp)`, checks `0xc0(%r13) < 0x10` (limit 16 entries).
  * Hit path at `0xffffffff807055f7`: Unlocks via `0xffffffff806cfe70` and works with `0xb8(%r13)` and `-0x54(%rbp)`; non-hit lookups also reference `0xffffffff804bbae0`, `0xffffffff82aca490`, and `0xffffffff8052e6d0`.
  * `0xffffffff80705675..0xffffffff807057fb`: Computes `%r12 = %rsi * 0x6088 + %r13 + 0xc8`, prepends to list at `0xb8(%r13)` (`0xc0(%r13)++`), sets `0x6020(%r12)` / `0x6022(%r12)` to `%cx`, selects `0x6080(%r12)` from `0x60ba8(%r13)` or (for `0x2006`/`0x2003`) `0x60bac(%r13)`, calls `0xffffffff80705c80`, fills bitfields in `-0x50(%rbp)..-0x3c(%rbp)`.
  * `0xffffffff807057fc..0xffffffff80705870`: Acquires global lock (`0xffffffff80e42a60`), calls `0xffffffff80e42bc0` (`VMMCALL 0x7`) and `0xffffffff80e42ae0` (`VMMCALL 0xa`), releases lock (`0xffffffff80e42ab0`), calls `0xffffffff80701ab0`, sets `0x6084(%r12) = 1` for `0x2006`/`0x2003`.
  * `0xffffffff80705872..0xffffffff80705972`: Frees allocations via `0xffffffff80e34e80` and `0xffffffff80e34ad0` (`0x4000`); error/panic paths (`0xffffffff80705912` / `0xffffffff8070593d`) call `0xffffffff80a01050`, `0xffffffff80a01710`, `0xffffffff80465040`, `'hv_iommu_enable_device error:%d 0x%x\n'` at `0xffffffff814feeb5` (`file_off=0x12feeb5`, `%edi = 0x3d`), `0xffffffff80ec8050` + `ud2`; epilog at `0xffffffff807058c8` checks canary.
* **`0xffffffff80701ab0`:** Acquires global lock (`0xffffffff80e42a60`), reads `0x6022(%r15)` into `%edi`, calls `0xffffffff80e42be0` (`VMMCALL 0x8`) then `0xffffffff80e42ae0` (`VMMCALL 0xa`), sets `or $0x1, %rbx` in table `0x6040(%r15)[%r14d]` on success, or traps via `0xffffffff80a01880` / `0xffffffff80ec8050` + `ud2` on error; preceded by scan loop `0xffffffff807019d7..0xffffffff80701aa7` (`not` + `bsf` for free bit `< 0x100` in `0x60948(%r13,%rcx,8)` and list walk `0xb8(%r13)` / `0x0(%r13)` where `0x6084(%r13) != 0`).
* **`0xffffffff80705c80`:** Locks `0x38(%rdi)`, checks `%r14 != 0xfffffffffffffff0`, writes `0x10000000` to `(%r14)` and `0x30000000` to `0x8(%r14)`, zeroes `0x10(%r14)..0x6008(%r14)` in 8-byte steps.
* **`0xffffffff80705d20`:** Shifts `%rsi` and `0x8(%rdi)` by `$0xc` (4 KB page granularity), clamps minimum to `0x1000` (`cmovae`), scans bitmap QWORDs from `0x10(%rdi)` via `not` + `bsf`.
* **`0xffffffff80705980` & `0xffffffff80705f40` (`is_io_alloc_target`):** `0xffffffff80705980` saves canary in `-0x30(%rbp)`, maps `%r9d` flags (`0x800`, `0x100`, `0x1000`) to masks (`0x100`, `0x340`, `0x80`) in `%ebx`, checks `0x6022(%rsi) == 0x2003`, `(%r15) << 0x32 != 0`, and `0x8(%r15)` alignment (`0x3fff`), masks `%r12` with `0xffffffffffffc000`, calls `0xffffffff80705f40` (`is_io_alloc_target`, string at `0xffffffff8155347c`, `file_off=0x135347c`). `0xffffffff80705f40` checks `cmpw $0x0, 0x6022(%rdi)` and otherwise faults via `0xffffffff80a01050`, `0xffffffff80a00fa0`, `0xffffffff80ec8050` (`'%s\n'` at `0xffffffff814d3665`, `file_off=0x12d3665`, `%edi = 0x5d`) + `ud2`. Unaligned paths hit `0xffffffff80705bfd` (`'##IOMMU: Unaligned io map. dev: 0x%x pa: 0x%016lx len:0x%012lx\n'` at `0xffffffff814a2948`, `file_off=0x12a2948`, `%edi = 0x61`) and `0xffffffff80705c41` (`'gpa:0x%lx aligned_start: 0x%lx\n'` at `0xffffffff81568294`, `file_off=0x1368294`, `%edi = 0x65`).
* **`0xffffffff80705f90` & `0xffffffff80706200`:** `0xffffffff80705f90` saves canary in `-0x30(%rbp)`, checks `16-KB` alignment (`0xffffffffffffc000`; unaligned branch `0xffffffff807061c3` uses `'gva:0x%lx aligned_start: 0x%lx\n'` at `0xffffffff81588324`, `file_off=0x1388324`, `%edi = 0x6d`, `0xffffffff80ec8050` + `ud2`), calls `0xffffffff80705f40`, `0xffffffff80b00ca0`, `0xffffffff80e42a60`, `0xffffffff80702500`, `0xffffffff80701ee0`, `0xffffffff80e42ab0`, and `0xffffffff80affc90`, checks bounds (`< 0x10000001` and `>= 0x40000000`, exit `0xffffffff807061a4`), locks via `0xffffffff806cf8d0`, shifts by `$0xc`, clears bitmap bits in QWORDs (`shlx`, `bzhi`, `shrx`) from `0x10(%r14)`, unlocks via `0xffffffff806cfe70`. Followed at `0xffffffff80706200` by a `0x28`-byte frame routine reading `+0x0..+0x18` from `%rdi`, zeroing `0x1c(%rdi)`, checking `%ebx` via `0xffffffff80a1a340` (`je 0xffffffff807062c3`), and testing `test $0x3, %r13b`.

---

## 5. SBL / KDF String Anchors, SLB2 Container & Emulation Notes

* **SBL / KDF / PUP String Offsets in `KD_14.22.elf`:**
  * `0x12f2619`: `decrypt_pup_header` (no direct 64-bit pointer references found at candidate bases `0x0`, `0xffffffff80000000`, `0xffffffff82000000`)
  * `0x13bd42a`: `_sceSblKdfIoctl`
  * `0x13c17dd`: `sceSblKdfCronosUserPersonalizedKey`
* **SLB2 Header & Container Prefix (`pup_head_1m.bin` / `safe.PS5UPDATE.PUP`):**
  * `0x00..0x1f`: `SLB2` magic (`53 4c 42 32`), version `3` (`03 00 00 00`), header fields (`0x10000`, `0x1`, `0x25bd55`, `0x0`)
  * `0x20..0x3f`: Entry fields (`0x2`, `0x4b7aa455`) and embedded name `PS5UPDATE1.PUP` at `0x30`
  * `0x40..0x1ff`: Zero padding (`0x00`)
  * `0x200..0x21f`: Isolated 32-byte high-entropy block (`532e71860f4754f425b37032986bf7171b97b31480ca719b7b338c24ec5b0b0e`)
  * `0x220..0x3df`: Zero padding (`0x00`)
  * `0x3e0..EOF`: High-entropy payload region (`~5.66–5.88` bits/byte over 64-byte samples)
* **Emulation & Open Follow-Ups (Post-Step 29):**
  * Unicorn emulation models (`rop_sim.py`, `uaf_sim.py`, `aslr_sim.py`, `webkit_sim.py`, `sim_0x6088.py`) with `4-KB` alignment (`0x1000` / `& ~0xFFF`) and log snapshots (`doku_1422_*.txt`).
  * Pending steps: callers of `0xffffffff80705f90`, continuation from `0xffffffff80706230` / `0xffffffff807062c3`, range `0xffffffff80705a30..0xffffffff80705c20`, and `VMMCALL` dispatch mapping (`0x4..0xb`, `0x1f`) in `hypervisor_14.22.elf`[span_7](start_span)[span_7](end_span)[span_8](start_span)[span_8](end_span)[span_9](start_span)[span_9](end_span)[span_10](start_span)[span_10](end_span)[span_11](start_span)[span_11](end_span)[span_12](start_span)[span_12](end_span)[span_13](start_span)[span_13](end_span)[span_14](start_span)[span_14](end_span)[span_15](start_span)[span_15](end_span)[span_16](start_span)[span_16](end_span)[span_17](start_span)[span_17](end_span)[span_18](start_span)[span_18](end_span)[span_19](start_span)[span_19](end_span)[span_20](start_span)[span_20](end_span)[span_21](start_span)[span_21](end_span).

---

## Copyright & License

Copyright (c) 2026 **KernelKatio**. All rights reserved.  
Licensed under the [MIT License](LICENSE).