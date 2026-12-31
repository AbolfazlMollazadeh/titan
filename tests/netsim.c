/* Userspace WAN emulator for tests: joins two network namespaces with a pair of
 * TUN devices and applies delay, a bottleneck rate, a tail-drop buffer (or a
 * policer) and random loss in each direction. Needs no netem kernel module.
 * It counts every packet it drops, by cause, so tests can account for loss.
 *
 * usage: netsim NS_A DEV_A NS_B DEV_B DELAY_MS RATE_MBIT BUFFER_KB LOSS_PERCENT [police]
 *   DELAY_MS one way; RATE_MBIT 0 = unlimited; police = drop instead of queueing.
 * Counters go to stdout on SIGUSR1 and at exit (SIGTERM).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#define SLOTS (1u << 17)
#define SLOT 1536

struct pkt { uint64_t due; uint32_t len; uint8_t data[SLOT - 12]; };
struct dir {
    const char *name;
    int in, out;
    struct pkt *q;
    atomic_uint head, tail;
    atomic_ullong pkts, bytes, drop_buffer, drop_random, drop_ring;
};
static uint64_t delay_ns, buffer;
static double rate, loss; /* bytes per ns; fraction */
static int police;

static uint64_t now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000ull + t.tv_nsec; }

static int tun(const char *ns, const char *dev) {
    char p[128];
    snprintf(p, sizeof p, "/var/run/netns/%s", ns);
    int n = open(p, O_RDONLY), f;
    if (n < 0 || setns(n, CLONE_NEWNET)) { perror(p); exit(1); }
    close(n);
    struct ifreq r = {.ifr_flags = IFF_TUN | IFF_NO_PI};
    snprintf(r.ifr_name, IFNAMSIZ, "%s", dev);
    if ((f = open("/dev/net/tun", O_RDWR)) < 0 || ioctl(f, TUNSETIFF, &r)) { perror(dev); exit(1); }
    int s = socket(2 /* AF_INET */, 2 /* SOCK_DGRAM */, 0);
    r.ifr_qlen = 10000; /* the emulated buffer is the bottleneck, not the TUN */
    ioctl(s, SIOCSIFTXQLEN, &r);
    close(s);
    return f;
}
static void *reader(void *a) {
    struct dir *d = a;
    double free_at = 0;
    unsigned seed = (unsigned)(uintptr_t)a ^ 12345;
    for (;;) {
        unsigned h = atomic_load_explicit(&d->head, memory_order_relaxed);
        struct pkt *p = &d->q[h % SLOTS];
        ssize_t n = read(d->in, p->data, sizeof p->data);
        if (n <= 0) { if (errno == EINTR) continue; return 0; }
        uint64_t t = now(), leave = t;
        d->pkts++; d->bytes += n;
        if (loss > 0 && rand_r(&seed) < loss * RAND_MAX) { d->drop_random++; continue; }
        if (rate > 0) {
            if (free_at < t) free_at = t;
            if ((free_at - t) * rate + n > buffer) { d->drop_buffer++; continue; }
            free_at += n / rate;
            if (!police) leave = free_at;
        }
        if (h - atomic_load_explicit(&d->tail, memory_order_acquire) >= SLOTS - 1) { d->drop_ring++; continue; }
        p->len = n; p->due = leave + delay_ns;
        atomic_store_explicit(&d->head, h + 1, memory_order_release);
    }
}
static void *writer(void *a) {
    struct dir *d = a;
    for (unsigned t = 0;; ) {
        if (t == atomic_load_explicit(&d->head, memory_order_acquire)) { usleep(50); continue; }
        struct pkt *p = &d->q[t % SLOTS];
        uint64_t n = now();
        if (p->due > n) { struct timespec s = {0, p->due - n < 50000 ? 50000 : (p->due - n > 900000000 ? 900000000 : p->due - n)}; nanosleep(&s, 0); continue; }
        while (write(d->out, p->data, p->len) < 0 && errno == EINTR) {}
        atomic_store_explicit(&d->tail, ++t, memory_order_release);
    }
    return 0;
}
int main(int c, char **v) {
    if (c < 9) { fprintf(stderr, "usage: netsim NS_A DEV_A NS_B DEV_B DELAY_MS RATE_MBIT BUFFER_KB LOSS_PERCENT [police]\n"); return 2; }
    int a = tun(v[1], v[2]), b = tun(v[3], v[4]);
    delay_ns = atof(v[5]) * 1e6; rate = atof(v[6]) / 8000.0; buffer = atof(v[7]) * 1024; loss = atof(v[8]) / 100; police = c > 9;
    static struct dir d[2];
    d[0] = (struct dir){.name = "A>B", .in = a, .out = b}; d[1] = (struct dir){.name = "B>A", .in = b, .out = a};
    sigset_t s; sigemptyset(&s); sigaddset(&s, SIGUSR1); sigaddset(&s, SIGTERM); sigaddset(&s, SIGINT);
    pthread_sigmask(SIG_BLOCK, &s, 0);
    for (int i = 0; i < 2; i++) {
        pthread_t t;
        d[i].q = malloc((size_t)SLOTS * sizeof(struct pkt));
        if (!d[i].q || pthread_create(&t, 0, reader, &d[i]) || pthread_create(&t, 0, writer, &d[i])) return 1;
    }
    puts("ready"); fflush(stdout);
    for (int sig;;) {
        sigwait(&s, &sig);
        for (int i = 0; i < 2; i++)
            printf("%s packets %llu bytes %llu dropped_buffer %llu dropped_random %llu dropped_emulator %llu\n", d[i].name,
                   (unsigned long long)d[i].pkts, (unsigned long long)d[i].bytes, (unsigned long long)d[i].drop_buffer,
                   (unsigned long long)d[i].drop_random, (unsigned long long)d[i].drop_ring);
        fflush(stdout);
        if (sig != SIGUSR1) return 0;
    }
}
