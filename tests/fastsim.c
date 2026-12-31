/* Like netsim.c, for multi-gigabit paths: TCP segments cross the emulator in the bundles
 * the kernel's segmentation offload makes, as they cross a real network card, so the
 * emulator itself needs little CPU time. Random loss and the tail of a full buffer still
 * take single segments: a bundle is cut around them. IPv4 only.
 *
 * usage: fastsim NS_A DEV_A NS_B DEV_B DELAY_MS RATE_MBIT BUFFER_KB LOSS_PERCENT [police]
 * JITTER_MS in the environment adds a delay that swings between 0 and that value.
 * FLOW_MBIT in the environment limits every connection (addresses and ports) to that rate,
 * with a bucket of 50 ms, as some providers do.
 * SIGUSR1 and the end print packets, bytes and drops of each direction.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <linux/virtio_net.h>
#include <netinet/ip.h>
#include <pthread.h>
#include <sched.h>
#include <math.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>
#define RING (512ull << 20)
#define VH sizeof(struct virtio_net_hdr)
struct rec { uint64_t due; uint32_t len, pad; };
struct dir { const char *name; int in, out; uint8_t *ring; _Atomic uint64_t head, tail; _Atomic uint64_t pkts, bytes, full, rnd, ringfull; };
static uint64_t base_ns; static double rate, loss, buffer; static int police; static double jit, flow;
static uint64_t now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000ull + t.tv_nsec; }
static int tun(const char *ns, const char *dev) {
    char p[128]; snprintf(p, sizeof p, "/var/run/netns/%s", ns);
    int n = open(p, O_RDONLY), f, sz = VH;
    if (n < 0 || setns(n, CLONE_NEWNET)) { perror(p); exit(1); }
    close(n);
    struct ifreq r = {.ifr_flags = IFF_TUN | IFF_NO_PI | IFF_VNET_HDR};
    snprintf(r.ifr_name, IFNAMSIZ, "%s", dev);
    if ((f = open("/dev/net/tun", O_RDWR)) < 0 || ioctl(f, TUNSETIFF, &r) || ioctl(f, TUNSETVNETHDRSZ, &sz) ||
        ioctl(f, TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO4)) { perror(dev); exit(1); }
    int s = socket(AF_INET, SOCK_DGRAM, 0); r.ifr_qlen = 10000; ioctl(s, SIOCSIFTXQLEN, &r); close(s);
    return f;
}
static uint32_t sum(const uint8_t *p, int n, uint32_t s) { for (int i = 0; i + 1 < n; i += 2) s += p[i] << 8 | p[i + 1]; if (n & 1) s += p[n - 1] << 8; return s; }
static uint16_t fold(uint32_t s) { while (s >> 16) s = (s & 0xffff) + (s >> 16); return s; }
static void put(struct dir *d, const uint8_t *hdr, int h, const uint8_t *data, int n, uint64_t due) {
    uint64_t head = d->head, need = (sizeof(struct rec) + h + n + 15) & ~15ull, off = head % RING;
    if (off + need > RING) { /* never wrap a record: the ring is mapped twice */ }
    if (head + need - d->tail > RING) { d->ringfull++; return; }
    struct rec *r = (void *)(d->ring + off); r->due = due; r->len = h + n;
    memcpy(r + 1, hdr, h); memcpy((uint8_t *)(r + 1) + h, data, n);
    d->head = head + need;
}
/* Forward segments [a, b) of a bundle. */
static void part(struct dir *d, uint8_t *p, int hl, int len, int mss, int a, int b, uint64_t due) {
    if (a >= b) return;
    uint8_t h[VH + 120]; memcpy(h, p, VH + hl);
    struct virtio_net_hdr *v = (void *)h; uint8_t *ip = h + VH; int ih = (ip[0] & 15) * 4; uint8_t *t = ip + ih;
    int from = a * mss, to = b * mss < len ? b * mss : len, n = to - from;
    uint32_t seq; memcpy(&seq, t + 4, 4); seq = htonl(ntohl(seq) + from); memcpy(t + 4, &seq, 4);
    if (to < len) t[13] &= ~9; /* FIN, PSH belong to the last */
    ip[2] = (hl + n) >> 8; ip[3] = hl + n; ip[10] = ip[11] = 0; uint16_t c = ~fold(sum(ip, ih, 0)); ip[10] = c >> 8; ip[11] = c;
    int tl = hl - ih + n; uint16_t s = fold(sum(ip + 12, 8, 6 + tl)); t[16] = s >> 8; t[17] = s;
    v->flags = VIRTIO_NET_HDR_F_NEEDS_CSUM; v->csum_start = ih; v->csum_offset = 16; v->hdr_len = hl;
    v->gso_type = n > mss ? VIRTIO_NET_HDR_GSO_TCPV4 : 0; v->gso_size = n > mss ? mss : 0;
    put(d, h, VH + hl, p + VH + hl + from, n, due);
}
static void *reader(void *a) {
    struct dir *d = a; static __thread uint8_t p[70000]; static __thread double used[65536]; double free_at = 0; uint64_t x = (uintptr_t)a | 1;
    for (;;) {
        ssize_t n = read(d->in, p, sizeof p);
        if (n <= (ssize_t)VH) { if (errno == EINTR) continue; return 0; }
        struct virtio_net_hdr *v = (void *)p; uint8_t *ip = p + VH; n -= VH;
        if (ip[0] >> 4 != 4) continue;
        int tso = v->gso_type == VIRTIO_NET_HDR_GSO_TCPV4, ih = (ip[0] & 15) * 4, hl = tso ? ih + (ip[ih + 12] >> 4) * 4 : 0;
        int mss = tso ? v->gso_size : n, len = n - hl, segs = (len + mss - 1) / mss, from = 0;
        uint64_t t = now(); if (free_at < t) free_at = t;
        uint64_t delay_ns = base_ns + (jit ? (uint64_t)(jit * 1e6 * fabs((double)(t / 1000 % 60000) / 30000 - 1)) : 0);
        d->pkts += segs; d->bytes += n + (segs - 1) * hl;
        uint32_t k; memcpy(&k, ip + ih, 4); double *f = &used[(k * 2654435761u) >> 16]; if (*f < t) *f = t;
        for (int i = 0; i < segs; i++) {
            int w = (i == segs - 1 ? len - i * mss : mss) + hl, drop = 0;
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            if (loss > 0 && (x >> 11) * 0x1p-53 < loss) { d->rnd++; drop = 1; }
            else if (rate > 0 && (free_at - t) * rate + w > buffer) { d->full++; drop = 1; }
            else if (flow > 0 && (*f - t) > 50e6) { d->full++; drop = 1; }
            else if (rate > 0) free_at += w / rate;
            if (flow > 0 && !drop) *f += w / flow;
            if (drop) {
                if (tso) part(d, p, hl, len, mss, from, i, (police ? t : (uint64_t)free_at) + delay_ns);
                from = i + 1;
            }
        }
        uint64_t due = (police ? t : (uint64_t)(rate > 0 ? free_at : t)) + delay_ns;
        if (from == 0) put(d, p, VH, ip, n, due);
        else if (tso) part(d, p, hl, len, mss, from, segs, due);
    }
}
static void *writer(void *a) {
    struct dir *d = a; prctl(PR_SET_TIMERSLACK, 1000);
    for (;;) {
        uint64_t t = d->tail; if (t == d->head) { usleep(30); continue; }
        struct rec *r = (void *)(d->ring + t % RING); uint64_t n = now();
        if (r->due > n) { uint64_t w = r->due - n < 20000 ? 20000 : r->due - n; struct timespec s = {0, w > 900000000 ? 900000000 : w}; nanosleep(&s, 0); continue; }
        while (write(d->out, r + 1, r->len) < 0 && errno == EINTR) {}
        d->tail = t + ((sizeof *r + r->len + 15) & ~15ull);
    }
    return 0;
}
int main(int c, char **v) {
    if (c < 9) { fputs("usage: fastsim NS_A DEV_A NS_B DEV_B DELAY_MS RATE_MBIT BUFFER_KB LOSS_PERCENT [police]\n", stderr); return 2; }
    int a = tun(v[1], v[2]), b = tun(v[3], v[4]);
    base_ns = atof(v[5]) * 1e6; if (getenv("JITTER_MS")) jit = atof(getenv("JITTER_MS")); if (getenv("FLOW_MBIT")) flow = atof(getenv("FLOW_MBIT")) / 8000; rate = atof(v[6]) / 8000; buffer = atof(v[7]) * 1024; loss = atof(v[8]) / 100; police = c > 9;
    static struct dir d[2]; d[0].name = "A>B", d[0].in = a, d[0].out = b, d[1].name = "B>A", d[1].in = b, d[1].out = a;
    sigset_t s; sigemptyset(&s); sigaddset(&s, SIGUSR1); sigaddset(&s, SIGTERM); sigaddset(&s, SIGINT); pthread_sigmask(SIG_BLOCK, &s, 0);
    for (int i = 0; i < 2; i++) {
        int m = memfd_create("ring", 0); if (m < 0 || ftruncate(m, RING)) return 1;
        d[i].ring = mmap(0, 2 * RING, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        for (int k = 0; k < 2; k++) if (mmap(d[i].ring + k * RING, RING, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, m, 0) == MAP_FAILED) return 1;
        pthread_t t; if (pthread_create(&t, 0, reader, &d[i]) || pthread_create(&t, 0, writer, &d[i])) return 1;
    }
    puts("ready"); fflush(stdout);
    for (int sig;;) {
        sigwait(&s, &sig);
        for (int i = 0; i < 2; i++) printf("%s packets %lu bytes %lu dropped_buffer %lu dropped_random %lu dropped_emulator %lu\n", d[i].name, d[i].pkts, d[i].bytes, d[i].full, d[i].rnd, d[i].ringfull);
        fflush(stdout); if (sig != SIGUSR1) return 0;
    }
}
