// Modified 2026-12 for the HONOR X9a 5G (RMO-NX1) temp-root chain; this is not upstream LSPrivilege.
package org.lsposed.lsprivilege.shizuku;

import org.lsposed.lsprivilege.shizuku.ILSPrivilegeCallback;
import org.lsposed.lsprivilege.shizuku.ILSPrivilegeStatusCallback;

interface ILSPrivilegeUserService {
    void destroy() = 16777114;
    void runExploit(int primaryCpu, int consumerCpu, boolean safeMode, boolean forceAttack, in byte[] profileBlob, @nullable String debugDir, ILSPrivilegeCallback callback, ILSPrivilegeStatusCallback statusCallback) = 2;
    void runExploitAsManager(int primaryCpu, int consumerCpu, boolean safeMode, boolean forceAttack, in byte[] profileBlob, @nullable String debugDir, @nullable String managerPackage, ILSPrivilegeCallback callback, ILSPrivilegeStatusCallback statusCallback) = 3;
    /** Runs a staged device chain (see DeviceChain) instead of the native backend. */
    void runChain(String chainId, ILSPrivilegeCallback callback, ILSPrivilegeStatusCallback statusCallback) = 4;
    /** Runs a shell script as root through the chain's worker; the chain must have completed in this boot. */
    void runRootScript(String chainId, String script, ILSPrivilegeCallback callback) = 5;
}
