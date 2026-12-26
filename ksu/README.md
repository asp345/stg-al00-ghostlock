# KernelSU late-load (jailbreak mode) — STG-AL00, 4.19.157-perf+

KernelSU manager **v3.3.2 (32767-7)** shows **Working [Jailbreak mode]** on
STG-AL00 (HarmonyOS 4.2.0.153, kernel `4.19.157-perf+`) with a `kernelsu.ko`
loaded after boot by `ghostlock_exe --insmod`.

## Files

| file | what |
|---|---|
| `kernelsu.ko` | kernel module, built for `4.19.157-perf+` (see recipe below) |
| `syms_hw_27.txt` | 27 non-exported symbols (link-time VA + name) for `kotool reloc` |
| `ksu_jb.sh` | device-side script: slide leak → kotool reloc → `--insmod` |

The manager APK (KernelSU v3.3.2, `me.weishu.kernelsu`) and the 3.3.2 ksud
binary are from the tiann/KernelSU release (`KernelSU_v3.3.2_32767-release.apk`,
`ksud-aarch64-linux-android`). `ghostlock_exe --insmod` copies ksud to
`/data/adb/ksud` while SELinux is relaxed (it is the kernel's `KSUD_PATH`).

## Module build recipe

Source: [xpad2-ksu-lateload](https://github.com/yoyicue/xpad2-ksu-lateload)
(`kernel/` + `uapi/`, commit ccfee6dc) — the only KernelSU main tree with a
`CONFIG_KSU_LEGACY_4_19` path. Upstream KernelSU (v3.3.2) does not compile on
4.19 (5.x APIs).

```sh
# kernel tree: Huawei 4.19.157 opensource + device config (hw_config.txt)
make ARCH=arm64 CC=clang-r383902 olddefconfig
make ARCH=arm64 CC=clang-r383902 modules_prepare
make ARCH=arm64 CC=clang-r383902 security/selinux/    # generates flask.h

# Module.symvers from the device vmlinux: __ksymtab/__ksymtab_gpl entries
# (name from the __ksymtab_<name> kallsyms symbols) + __kcrctab/__kcrctab_gpl
# 4-byte CRCs -> 0x%08x\tname\tvmlinux\tEXPORT_SYMBOL[_GPL]  (12,403 lines).
# Without it modpost leaves __versions empty and the loader rejects the ko
# ("disagrees about version of symbol module_layout").

# vermagic must be 4.19.157-perf+ (the device has the "+"):
#   include/generated/utsrelease.h: #define UTS_RELEASE "4.19.157-perf+"

make -j12 ARCH=arm64 CC=clang-r383902 M=.../xpad2/kernel \
     CONFIG_KSU=m CONFIG_KSU_LEGACY_4_19=y KSU_VERSION=32767 modules
```

Notes:
- Build **without** `CONFIG_KSU_DISABLE_MANAGER` — with it `is_manager()` is
  reduced to `uid == 0` and the manager app (uid 10xxx) gets no supercall
  response ("Unsupported" screen).
- The xpad2 source needs two tiny 4.19 fixes: `strscpy_pad` fallback
  (allowlist.c, added in 4.20) and `include/uapi` symlink + top-level `uapi/`.
- The resulting ko has 140 undefined symbols; 113 are exported (resolved via
  the kernel's ksymtab) and **27 are not exported** (kallsyms-only) —
  `syms_hw_27.txt`. `kotool reloc <ko> syms_hw_27.txt <slide> out.ko` rewrites
  those 27 `SHN_UNDEF` entries to `SHN_ABS` with runtime addresses.

## Load flow (`ghostlock_exe --insmod <relocated.ko>`)

1. **prep** (leaf zero writes, still shell SID):
   - `sig_enforce` (`0xffffff800a60ba98`) = 0 — CONFIG_MODULE_SIG_FORCE
   - `modules_disabled` (`0xffffff800a945a50`) = 0 — may_init_module EPERM
   - `module_blacklist` (`0xffffff800a945a58`) = NULL — load_module EPERM
   - `selinux_state.initialized` (`0xffffff800ab58002`) = 0 → `security_compute_av()`
     returns `allowed=0xffffffff`
2. **cred prep** (P50-style, own cred — not init_cred):
   - leaf zero `cred->uid` (uid/gid=0) → `setresuid(0,0,0)` commits a private cred
   - pointer write `cred->cap_effective` (0x38) ← `canon(0xffffff800ab5c502)`
     (low 21 bits carry CAP_SYS_MODULE bit16 | CAP_DAC_OVERRIDE bit1)
   - pointer write `cred->security` (0x78) ← `canon(0xffffff800ab5c500)`
     (zero blob → sid 0 → AVC key (0,0,tclass) is a guaranteed miss → allow-all)

   Why sid 0: `avc_denied()` is hard-coded to enforcing when
   CONFIG_SECURITY_SELINUX_DEVELOP is off, so a cached
   `(kernel,kernel,capability sys_module)` deny survives `initialized=0`.
3. **init_module(buf,len,"")** from memory (no fd: after the cred swap the
   process's SELinux SID is 0 and shell-labelled fds are denied).
4. **install ksud**: copy `/data/local/tmp/ksud332b` → `/data/adb/ksud` (0755)
   while initialized=0 and uid 0.
5. **restore** `selinux_state.initialized` = 1: pointer write
   `canon(0xffffff800ab5c501)` at `initialized` (low byte 0x01). The other
   bytes spill over `policycap[0..6]` (non-zero => those policy capabilities
   enabled — same residue the P50 chain accepts). Without this restore zygote
   dies on the next app fork (`selinux_android_setcontext` fails).
6. park (never exit after the cred swap — the exit-time futex walk can panic).

## Result

Manager 3.3.2 home: **Working [Jailbreak mode]**, `Version: 16-2`,
Kernel 4.19.157-perf+, SELinux Enforcing, Seccomp Filter.

Open items:
- **"Kernel update required"** banner: kernel UAPI 2 (xpad2 fork) vs manager
  UAPI 7. The 3.3.2 kernel code does not build on 4.19 (5.x APIs) — porting it
  to the legacy path is the remaining work for a version-matched module.
- `su` needs the allowlist (`/data/adb/ksu/.allowlist` is empty): sucompat
  hooks only fire for allowed uids (`ksu_is_allow_uid_for_current`).
- The module is RAM-only (a reboot removes it).
