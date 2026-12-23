# KernelSU-Next-S22

Clean-room open-source fork of [`KernelSU-Next/KernelSU-Next`](https://github.com/KernelSU-Next/KernelSU-Next) (`v3.4.2` / `4c706b593866`) adding modular Samsung Galaxy S22 compatibility helpers.

## Target

- **Device:** Samsung Galaxy S22 (`SM-S901B` / Exynos 2200 `r0s`)
- **Firmware:** `S901BXXSNGZD7` (Android 16 / One UI 8.0)
- **Kernel:** `5.10.237-android12-9-31999025-abS901BXXSNGZD7`
- **Module vermagic:**
  ```text
  5.10.237-android12-9-31999025-abS901BXXSNGZD7 SMP preempt mod_unload modversions aarch64
  ```
- **Kernel source:** Samsung Open Source `SM-S901B_16_Opensource.zip` + delta `SM-S901B_16_Opensource_S901BXXSNGZD7.zip` (`s5e9925-r0sxxx_defconfig`)
- **Toolchain:** `clang-r416183b` (Android clang 12.0.5)

## What This Fork Adds

- `kernel/samsung/samsung_compat.h` & `kernel/samsung/samsung_compat.c` (`CONFIG_KSU_SAMSUNG_COMPAT`):
  - Kallsyms-aware symbol resolver (`ksu_init_symbols`, `ksu_kallsyms_lookup_name`, `ksu_lookup_name_unrestricted`) bootstrapped via a temporary kprobe on `kallsyms_on_each_symbol`.
  - PTE read/write/exec helpers (`ksu_pte_init`, `ksu_make_rw_pte`, `ksu_make_exec_pte`, `ksu_write_kernel_protected`) walking `swapper_pg_dir`.
  - CFI bypass (`ksu_early_cfi_bypass`, `ksu_patch_cfi_functions`) patching `__cfi_slowpath`, `__cfi_slowpath_diag`, `__cfi_check_fail`, `report_cfi_failure`, and `__ubsan_handle_cfi_check_fail_abort` using resolved `aarch64_insn_write`.
  - Runtime detection for Samsung KDP (`kdp_assign_pgd`, `kdp_usecount_dec_and_test`), DEFEX (`task_defex_enforce`), and RKP (`is_rkp_ro_buffer`, `rkp_ro_alloc`).
- `kernel/samsung/soft_reboot_guard.c` (`CONFIG_KSU_SOFT_REBOOT_GUARD`):
  - Reboot notifier guard to coordinate soft reboots on volatile late-load sessions.
- Wired into `kernel/Kconfig`, `kernel/Kbuild`, and `kernel/core/init.c`.

## Building

### LKM (`.ko`)

```bash
export PLATFORM_VERSION=12
export ANDROID_MAJOR_VERSION=s
export TARGET_SOC=s5e9925
export LLVM=1 LLVM_IAS=1 ARCH=arm64
export CLANG_TRIPLE=aarch64-linux-gnu-
export CROSS_COMPILE=aarch64-linux-gnu-
export LOCALVERSION="-android12-9-31999025-abS901BXXSNGZD7"
export PATH="/path/to/clang-r416183b/bin:$PATH"

make -C /path/to/kernel_src s5e9925-r0sxxx_defconfig
make -C /path/to/kernel_src olddefconfig
make -C /path/to/kernel_src -j$(nproc) modules_prepare
make -C /path/to/kernel_src -j$(nproc) \
  M=$(pwd)/kernel src=$(pwd)/kernel \
  CONFIG_KSU=m \
  CONFIG_KSU_SAMSUNG_COMPAT=y \
  CONFIG_KSU_SOFT_REBOOT_GUARD=y \
  KBUILD_MODPOST_WARN=1 modules
llvm-strip --strip-debug -o kernelsu-v3.4.2-r0s-S901BXXSNGZD7-kdp.ko kernel/kernelsu.ko
```

### Manager APK (`arm64-v8a`)

```bash
cd userspace/ksud
cargo ndk --platform 26 -t arm64-v8a build --release
mkdir -p ../../manager/app/src/main/jniLibs/arm64-v8a
cp target/aarch64-linux-android/release/ksud ../../manager/app/src/main/jniLibs/arm64-v8a/libksud.so

cd ../../manager
./gradlew assembleRelease
```

## References

- Upstream: [`KernelSU-Next/KernelSU-Next`](https://github.com/KernelSU-Next/KernelSU-Next) (`v3.4.2`) and [`tiann/KernelSU`](https://github.com/tiann/KernelSU)
- Closed-source reference analyzed for feature parity: [`Bodo121/KSU-S22`](https://github.com/Bodo121/KSU-S22)
