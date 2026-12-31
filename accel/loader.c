// SPDX-License-Identifier: AGPL-3.0-only
// titan-accel: load, unload or show the HEKATON accelerator.
//
// "load" adds the congestion control "hekaton" to the running kernel and nothing else:
// no default is changed and no existing connection is touched. It is gone after
// "unload" or a reboot.
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/vfs.h>
#include <unistd.h>

#define NAME "hekaton"
#define PIN "/sys/fs/bpf/titan_hekaton"
#define BPF_FS 0xcafe4a11

extern const unsigned char new_start[], new_end[], old_start[], old_end[];
__asm__(".section .rodata\n.balign 8\n"
        ".global new_start\nnew_start: .incbin \"" OBJ_NEW "\"\n.global new_end\nnew_end:\n.balign 8\n"
        ".global old_start\nold_start: .incbin \"" OBJ_OLD "\"\n.global old_end\nold_end:\n"
        ".previous\n");

static int verbose;
static int keep(enum libbpf_print_level l, const char *f, va_list a) {
    (void)l;
    return verbose ? vfprintf(stderr, f, a) : 0;
}
static int present(void) {
    char b[512] = " ";
    FILE *f = fopen("/proc/sys/net/ipv4/tcp_available_congestion_control", "r");
    if (!f)
        return 0;
    size_t n = fread(b + 1, 1, sizeof b - 3, f);
    fclose(f);
    for (size_t i = 0; i <= n; i++)
        if (b[i] == '\n')
            b[i] = ' ';
    b[n + 1] = ' ';
    return strstr(b, " " NAME " ") != NULL;
}
static int try_load(const unsigned char *p, size_t n) {
    LIBBPF_OPTS(bpf_object_open_opts, o, .object_name = "titan_hekaton");
    struct bpf_object *obj = bpf_object__open_mem(p, n, &o);
    if (!obj)
        return -errno;
    int e = bpf_object__load(obj);
    struct bpf_map *m = bpf_object__find_map_by_name(obj, NAME);
    if (!e && !m)
        e = -ENOENT;
    struct bpf_link *l = NULL;
    if (!e && !(l = bpf_map__attach_struct_ops(m)))
        e = -errno;
    if (!e && (e = bpf_map__pin(m, PIN)))
        bpf_link__destroy(l), l = NULL;
    if (l)
        bpf_link__disconnect(l); // stays registered when this program ends
    if (l)
        bpf_link__destroy(l);
    bpf_object__close(obj);
    return e;
}
int main(int argc, char **argv) {
    const char *c = argc > 1 ? argv[1] : "";
    verbose = argc > 2 && !strcmp(argv[2], "-v");
    if (!strcmp(c, "status")) {
        int on = present();
        puts(on ? "loaded" : "not loaded");
        return on ? 0 : 3;
    }
    if (geteuid()) {
        fputs("Error: run as root\n", stderr);
        return 1;
    }
    if (!strcmp(c, "load")) {
        if (present()) {
            puts("already loaded");
            return 0;
        }
        struct statfs s;
        if (statfs("/sys/fs/bpf", &s) || s.f_type != BPF_FS) {
            fputs("Error: /sys/fs/bpf is not a BPF file system\n", stderr);
            return 1;
        }
        if (access("/sys/kernel/btf/vmlinux", R_OK)) {
            fputs("Error: this kernel has no type information (BTF)\n", stderr);
            return 1;
        }
        unlink(PIN);
        struct rlimit r = {RLIM_INFINITY, RLIM_INFINITY};
        setrlimit(RLIMIT_MEMLOCK, &r);
        libbpf_set_print(keep);
        int e = try_load(new_start, new_end - new_start);
        if (e) {

            e = try_load(old_start, old_end - old_start);
        }
        if (e || !present()) {
            fprintf(stderr,
                    "Error: this kernel does not accept the accelerator (%s). It needs Linux 6.0 or later.\n"
                    "HEKATON works without it and uses BBR. Details: titan-accel load -v\n",
                    strerror(-e));
            return 1;
        }
        puts("loaded");
        return 0;
    }
    if (!strcmp(c, "unload")) {
        int fd = bpf_obj_get(PIN), zero = 0;
        if (fd < 0) {
            if (!present()) {
                puts("not loaded");
                return 0;
            }
            fputs("Error: a congestion control of this name exists that TITAN did not load\n", stderr);
            return 1;
        }
        if (bpf_map_delete_elem(fd, &zero) && errno != ENOENT) {
            perror("Error: unload");
            return 1;
        }
        unlink(PIN);
        puts("unloaded; connections that use it keep it until they end");
        return 0;
    }
    fputs("Usage: titan-accel load|unload|status [-v]\n", stderr);
    return 2;
}
