#!/system/bin/sh
# ksu_jb.sh — STG-AL00 KernelSU late-load (jailbreak mode), device side
#
# Prereq (push to /data/local/tmp):
#   ghostlock_exe   (prebuilt/ghostlock_exe, supports --insmod)
#   kotool          (from pd1981-jailbreak assets; ko relocation tool)
#   syms_hw_27.txt  kernelsu.ko   ksud332b   ksu332b.apk
#   (manager APK installs with: pm install -r /data/local/tmp/ksu332b.apk)
#
# Flow: slide leak -> kotool reloc -> --insmod
#   (prep writes -> P50-style cred prep -> init_module -> ksud install ->
#    selinux initialized restore -> park).  Takes ~2 minutes; the perf task
#    leak is probabilistic — retry after a reboot if it reports cands=0.
D=/data/local/tmp
L=$D/ksu_jb.log
say() { echo "[$(date +%H:%M:%S)] $*" | tee -a $L; }

# 0) EDEADLK precondition: PowerGenie / IAware disabled
pm disable-user --user 0 com.huawei.powergenie >/dev/null 2>&1
pm disable-user --user 0 com.huawei.iaware >/dev/null 2>&1
rm -f $D/gl.slot

# 1) KASLR slide
SLIDE=$($D/ghostlock_exe 2>&1 | sed -n 's/.*slide=\([0-9a-f]*\).*/0x\1/p' | head -1)
say "slide=$SLIDE"
[ -z "$SLIDE" ] && { say "FAIL: no slide"; exit 1; }

# 2) relocate the 27 non-exported symbols (SHN_UNDEF -> SHN_ABS + runtime VA)
$D/kotool reloc $D/kernelsu.ko $D/syms_hw_27.txt $SLIDE $D/su_rt.ko 2>/dev/null || \
  $D/kotool reloc $D/kernelsu.ko $D/syms_hw_27.txt $SLIDE $D/su_rt.ko || { say "FAIL: kotool"; exit 2; }

# 3) load + ksud install + selinux restore
(setsid $D/ghostlock_exe --insmod $D/su_rt.ko --fake-lock-window --detach \
    --probe-cycle --no-rt --attempts 1 --leak-timeout 60 --fsync \
    --log-file $D/gl-insmod.log </dev/null >$D/insmod.out 2>&1 &)
sleep 100

if grep -q '^kernelsu ' /proc/modules; then
  say "kernelsu loaded: $(grep '^kernelsu ' /proc/modules)"
else
  say "FAIL: kernelsu not loaded — see $D/gl-insmod.log"
  exit 3
fi

# 4) manager (needs screen unlocked; Huawei AMS refuses while locked)
if ! pm list packages | grep -q me.weishu.kernelsu; then
  pm install -r $D/ksu332b.apk && say "manager installed"
fi
pm enable --user 0 me.weishu.kernelsu >/dev/null 2>&1
input keyevent KEYCODE_WAKEUP
am start -n me.weishu.kernelsu/.ui.MainActivity
say "DONE"
