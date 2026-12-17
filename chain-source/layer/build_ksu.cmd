@echo off
rem Build the userspace KernelSU layer for the device chain. Never touches the exploit.
rem   rmo_su                 the su daemon/client, now owning the KernelSU state
rem   libkshim.so            preloaded into the manager's real ksud
rem   libkernelsu-ksu.so     JNI glue standing in for KernelSU v3.3.1's libkernelsu.so
rem (One manager at a time: the Resukisu glue is not built or shipped. Its variant is the
rem  same ksu_jni.c with KSU_JNI_PACKAGE=com_resukisu_resukisu KSU_JNI_PATH=com/resukisu/resukisu
rem  KSU_JNI_FLAVOR=2, should it ever be wanted.)
rem Host paths from the original build were replaced: set NDK to your NDK r27c below.
rem Run from this directory (the sources sit next to this script). Outputs land here.
setlocal
set NDK=C:\path\to\android-ndk-r27c
set BIN=%NDK%\toolchains\llvm\prebuilt\windows-x86_64\bin
set T=--target=aarch64-linux-android29
set CFLAGS=-O2 -Wall -Wextra
set SOFLAGS=-shared -fPIC -Wl,-z,max-page-size=16384
cd /d "%~dp0"

"%BIN%\clang.exe" %T% %CFLAGS% rmo_su.c rmo_ksu_core.c -o rmo_su.new || exit /b 1
"%BIN%\clang.exe" %T% %CFLAGS% %SOFLAGS% -fno-builtin -U_FORTIFY_SOURCE -Wl,-soname,libkshim.so kshim.c rmo_ksu_client.c -o libkshim.so || exit /b 1
"%BIN%\clang.exe" %T% %CFLAGS% %SOFLAGS% -Wl,-soname,libkernelsu.so -DKSU_JNI_PACKAGE=me_weishu_kernelsu -DKSU_JNI_PATH=me/weishu/kernelsu -DKSU_JNI_FLAVOR=1 ksu_jni.c rmo_ksu_client.c -llog -o libkernelsu-ksu.so || exit /b 1
if errorlevel 1 exit /b 1

"%BIN%\llvm-strip.exe" rmo_su.new -o rmo_su || exit /b 1
del rmo_su.new
for %%f in (libkshim.so libkernelsu-ksu.so) do @(
  "%BIN%\llvm-strip.exe" %%f --strip-unneeded -o %%f.stripped || exit /b 1
  move /y %%f.stripped %%f >nul || exit /b 1
)
dir /b rmo_su libkshim.so libkernelsu-ksu.so
echo BUILD_OK
