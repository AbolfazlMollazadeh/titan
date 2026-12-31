# Kernel compatibility

    sudo titan kernel            # also in the panel: Network Diagnostics > Kernel, for each server
    sudo titan kernel upgrade    # shows an optional newer kernel; asks before it does anything

**TITAN and HEKATON run on every supported system without the accelerator.** Only the accelerator depends on the kernel.

| State | Meaning |
|---|---|
| ACTIVE | in use by connections right now |
| AVAILABLE BUT DISABLED | this kernel can run it, nobody switched it on |
| SUPPORTED | the requirement is met |
| UNSUPPORTED | not possible here; the line says why |
| FALLBACK | the tunnel works, with BBR or the system's default instead |
| ERROR | switched on but not loaded, or the engine does not run |

## What the accelerator needs, and why

It is a TCP congestion control written in BPF (`struct_ops`), loaded into the running kernel as a new choice named `hekaton`.

| Requirement | Reason |
|---|---|
| Linux 6.0 or newer | older kernels do not let a BPF congestion control set the pacing rate of a connection |
| BTF, `/sys/kernel/btf/vmlinux` | the program is adjusted to this kernel's data layout when it is loaded (CO-RE); no headers, no compiler |
| `CONFIG_BPF_SYSCALL`, BPF JIT on | the kernel refuses BPF congestion controls without the JIT |
| CAP_BPF, CAP_PERFMON, CAP_NET_ADMIN, CAP_SYS_ADMIN for the loader | usually missing in containers. The engine never has them; a separate service loads and exits |
| no lockdown in confidentiality mode | it forbids BPF from reading kernel memory |

Two versions are in the program: for 6.10 and newer, and for 6.0 to 6.9 (the kernel changed the interface). Every
connection asks for `hekaton` by name (`TCP_CONGESTION`). If the kernel refuses, the engine takes `bbr`, then the system's default.
**The system's default congestion control is never changed**, and other programs are not affected.

What a connection really uses is read back from the socket, not assumed: see "Active connections".
Each server accelerates what it *sends*. Downloads of your users depend on the foreign server.

| System | Kernel | Accelerator |
|---|---|---|
| Ubuntu 22.04 | 5.15 | no; with the official HWE kernel (6.8): yes |
| Ubuntu 24.04 | 6.8 | yes |
| Ubuntu 26.04 | 7.0 | yes, reported by the operator of the first real servers |
| Debian 12 | 6.1 | same kernel series tested, Debian itself not |

## The optional newer kernel

`titan kernel upgrade` shows the present and the recommended kernel, benefits, risks, free space, the exact command and how to
go back. It is offered only where the distribution itself has a newer kernel (Ubuntu HWE). Nothing happens unless you type
the confirmation. TITAN never restarts the server and never removes the present kernel.

To go back: at the boot menu choose *Advanced options for Ubuntu* and the old kernel, then
`sudo apt remove linux-generic-hwe-22.04`. Have a console of your provider at hand before you restart a remote server.
