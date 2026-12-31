// SPDX-License-Identifier: GPL-2.0-only
// HEKATON accelerator: TCP congestion control "hekaton" for Linux 6.0 and later (older ones do not let BPF set the
// pacing rate).
//
// All connections between the same two addresses share one model of the path. Once per
// round trip it takes the delivery rate, loss and queue of all of them together, decides
// the total sending rate, and gives every busy connection an equal part. It
//   - tells loss that sending less does not cure from loss it causes itself, by
//     sending without compensation for a round now and then ("test"), and compensates
//     only the former;
//   - drains the queue it has built, and gives way like others do when a queue that
//     belongs to somebody else does not shrink ("comp").
// It applies to a socket only if the program that owns the socket asks for it by name.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
char _license[] SEC("license") = "GPL";
#define SEC_NS 1000000000ull
#define NE 8
struct bkey {
    __u64 net;
    __u32 src[4], dst[4];
};
struct bpath {
    __u64 start, C, F, S;  // epoch start ns; capacity, per-flow and total send rate in bytes/s
    __u64 del, sent, lost; // bytes in this epoch
    __u64 rate[NE], minrtt_at;
    __u32 lossp[NE]; // per-epoch loss, 1/1024
    __u32 minrtt, nextmin, eprtt, p, n, phase, busy, pbusy, full, stale, limited, epoch, gain, q, base, test, tests,
        boost, cyc, lastq, stuck, comp, cut, clean, q0, again;
    __u64 psr; // send rate of the epoch before: what is delivered now was sent then
    __u64 fullbw;
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1024);
    __type(key, struct bkey);
    __type(value, struct bpath);
} paths SEC(".maps");
struct bflow {
    __u32 segs, epoch, small, pad;
    __u64 bytes;
};
struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct bflow);
} flows SEC(".maps");
volatile const __u32 UPGAIN = 1280, COMPGAIN = 1536, HOLDGAIN = 1200, DRAINGAIN = 800, CWGAIN = 2048, MAXP = 420, QDIV = 8, CYCLE = 8;

static __always_inline struct bpath *get(struct sock *sk, int create) {
    struct bkey k = {};
    k.net = sk->__sk_common.skc_net.net->net_cookie;
    if (sk->__sk_common.skc_family == 10 /* AF_INET6 */) {
        BPF_CORE_READ_INTO(&k.src, sk, __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32);
        BPF_CORE_READ_INTO(&k.dst, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr32);
    } else {
        k.src[0] = sk->__sk_common.skc_rcv_saddr;
        k.dst[0] = sk->__sk_common.skc_daddr;
    }
    struct bpath *p = bpf_map_lookup_elem(&paths, &k);
    if (!p && create) {
        struct bpath z = {};
        bpf_map_update_elem(&paths, &k, &z, BPF_NOEXIST);
        p = bpf_map_lookup_elem(&paths, &k);
    }
    return p;
}
static __always_inline void apply(struct sock *sk, struct bpath *p) {
    struct tcp_sock *tp = (struct tcp_sock *)sk;
    __u32 mss = tp->mss_cache;
    if (!mss)
        mss = 1400;
    if (!p->minrtt || !p->F) {
        if (tp->snd_cwnd < 32)
            tp->snd_cwnd = 32;
        return;
    }
    __u64 f = p->F;
    __u32 b = p->busy, pb = p->pbusy ? p->pbusy : 1;
    if (b > pb)
        f = f * pb / b;
    __u64 lim = sk->sk_max_pacing_rate;
    if (f > lim)
        f = lim;
    if (f < 20000)
        f = 20000;
    sk->sk_pacing_rate = f;
    __u64 w = f * p->minrtt / 1000000 * CWGAIN / 1024 / mss;
    w += w < 9 ? w + 3 : 12; // on slow paths fixed extra packets would be a queue
    if (w > 1000000)
        w = 1000000;
    if (w > tp->snd_cwnd_clamp)
        w = tp->snd_cwnd_clamp;
    tp->snd_cwnd = w;
}
static __always_inline void roll(struct bpath *p, __u64 now, __u64 dt) {
    __u64 del = __sync_lock_test_and_set(&p->del, 0), sent = __sync_lock_test_and_set(&p->sent, 0),
          lost = __sync_lock_test_and_set(&p->lost, 0);
    __u32 busy = p->busy;
    p->pbusy = busy;
    __sync_lock_test_and_set(&p->busy, 0);
    __u32 e = p->epoch + 1;
    p->epoch = e;
    __u64 rate = del * SEC_NS / dt, sr = sent * SEC_NS / dt, C0 = p->C;
    __u32 i = e % NE;
    __u32 limited = !busy || (p->S && sr < p->S * 7 / 8); // demand, not the path, set this rate
    __u32 q = p->eprtt && p->eprtt != ~0u && p->minrtt && p->eprtt > p->minrtt ? p->eprtt - p->minrtt : 0;
    p->q = q;
    p->eprtt = ~0u;
    __u64 m = 0;
    __u32 lp = ~0u, l = 0, have = del + lost > 14000;
    if (have) {
        l = lost * 1024 / (del + lost);
        p->lossp[i & (NE - 1)] = l;
    }
    if (p->test == 2) {
        if (have && !limited && (l < p->base || q < p->minrtt / QDIV + 3000))
            p->base = l;
        p->test = 0;
    } else if (p->test == 1)
        p->test = 2; // losses show one epoch later
    p->rate[i & (NE - 1)] = (limited && rate < C0) ? C0 : rate;
    for (int k = 0; k < NE; k++) {
        if (p->rate[k] > m)
            m = p->rate[k];
        if (p->lossp[k] < lp)
            lp = p->lossp[k];
    }
    if (p->full && !limited && q > p->minrtt / 2 && q > 10000 &&
        rate + rate / 5 < m) { // full queue yet slower than believed: capacity fell
        m = rate + rate / 16;
        for (int k = 0; k < NE; k++)
            p->rate[k] = p->rate[k] > m ? m : p->rate[k];
    }
    if (p->comp && have && l > p->base + 205 && lost > 4000 &&
        e - p->cut > NE) { // a fifth lost although the others have had their share: give way
        m = m * 14 / 16;
        p->cut = e;
        for (int k = 0; k < NE; k++)
            p->rate[k] = p->rate[k] > m ? m : p->rate[k];
    }
    p->C = m;
    __u32 cap = p->base + p->base / 4 + 20, want = 0;
    if (lp > cap) {
        want = 1;
        lp = cap;
    }
    if (lp > MAXP)
        lp = MAXP;
    __u32 g, raw = 0;
    if (!p->full) {
        g = p->again ? 2048 : 4096; // the rate just seen was sent a round trip ago: this doubles it every round trip
        if (!p->fullbw)
            p->q0 = q; // was there before this path was used, so it says nothing about our rate
        if (!limited) {
            if (m > p->fullbw * 5 / 4) {
                p->fullbw = m;
                p->n = 0;
            } else if (++p->n >= 3 && (q > p->minrtt / QDIV || l > p->base + 256 || p->n >= 10))
                p->full = 1;
        }
        if (have && q > p->q0 + p->minrtt / 4 && q > p->q0 + 5000)
            p->full = 1;
        // A quarter less arrives than was sent, beyond what this path always loses: that was its limit.
        if (have && !limited && lp != ~0u && l > lp + 20 && rate < p->psr / 1024 * (1024 - lp) * 3 / 4)
            p->full = 1;
        if (p->full && p->q0 > 5000 && p->q0 > p->minrtt / QDIV) { // others were here first, the queue is theirs
            g = 1024;
            p->phase = 3;
            p->comp = 1;
            p->stuck = 4;
        } else if (p->full) {
            g = 512;
            p->phase = 1;
        }
    } else {
        if (p->phase == 1 && !limited && rate > C0 * 9 / 8) {
            p->full = 0;
            p->n = 0;
            p->fullbw = rate;
            p->q0 = 0;
            p->again = 1;
            g = 1536;
        } // capacity appeared: climb again
        else {
            if (p->phase == 1 && !limited) {
                if (rate > C0 + C0 / 25 && q < 3000 + p->minrtt / QDIV && l <= p->base + 64)
                    p->clean++;
                else
                    p->clean = 0;
            }
            if (!limited || p->phase) {
                p->phase = (p->phase + 1) % (p->comp ? 4 : CYCLE);
                if (!p->phase)
                    p->cyc++;
            }
            g = p->phase == 0   ? (p->comp        ? COMPGAIN
                                   : p->clean > 1 ? (p->clean > 6 ? 2900 : UPGAIN + p->clean * 256)
                                                  : UPGAIN)
                : p->comp       ? (p->phase == 1 && p->cyc % 4 == 0 ? 640 : HOLDGAIN) // see `mine` below
                : p->phase == 1 ? DRAINGAIN
                                : 1024;
            __u32 qt = p->minrtt / QDIV;
            if (qt < 3000)
                qt = 3000;
            if (p->phase > 1 && q > qt && !p->comp)
                g = q > 3 * qt ? 700 : 900;
            // One short drain in four cycles shows whose queue it is. If it follows, it was ours alone.
            __u32 mine = p->comp && p->phase == 2 && p->cyc % 4 == 0 && q + q / 4 < p->lastq;
            // Yielding does not shrink the queue: it belongs to somebody else. Hold our share instead of starving.
            if (mine) {
                p->comp = 0;
                p->stuck = 0;
            } else if (q > qt) {
                if (p->phase != 1 && q + q / 8 >= p->lastq && !limited) {
                    if (++p->stuck >= 4)
                        p->comp = 1;
                } else if (p->stuck && q + q / 8 < p->lastq)
                    p->stuck--;
            } else if (p->stuck > 2)
                p->stuck = 2;
            else {
                p->stuck = 0;
                p->comp = 0;
            }
            p->lastq = q;
            if (p->phase == 2 && (want || (lp > 30 && p->cyc % 4 == 0)) && !p->test) {
                raw = 1;
                g = 960;
                p->test = 1;
            }
        }
    }
    p->psr = sr;
    p->p = lp;
    p->gain = g;
    __u64 S = m * g / 1024;
    if (!raw)
        S = S * 1024 / (1024 - lp);
    if (S < 100000)
        S = 100000;
    if (!p->full && p->minrtt) { // never below 32 packets of each link, what any of them would send alone
        __u64 least = 46000000000ull / p->minrtt * (busy < 1 ? 1 : busy > 16 ? 16 : busy);
        if (S < least)
            S = least;
    }
    __u32 bo = p->boost < 1024 ? 1024 : p->boost; // some flows cannot use their share: spread the rest
    if (busy > 1 && p->S && sr < p->S * 15 / 16)
        bo += bo / 10;
    else
        bo -= (bo - 1024) / 4;
    if (bo > busy * 1024)
        bo = busy * 1024;
    if (bo < 1024)
        bo = 1024;
    p->boost = bo;
    p->S = S;
    p->F = busy > 1 ? S * bo / 1024 / busy : S;
    if (p->nextmin && now - p->minrtt_at > 10 * SEC_NS) {
        p->minrtt = p->nextmin;
        p->nextmin = ~0u;
        p->minrtt_at = now;
    }
}
SEC("struct_ops") void BPF_PROG(hk_init, struct sock *sk) {
    struct tcp_sock *tp = (struct tcp_sock *)sk;
    struct bpath *p = get(sk, 1);
    __sync_bool_compare_and_swap(&sk->sk_pacing_status, 0 /* NONE */, 1 /* NEEDED */);
    tp->snd_ssthresh = 0x7fffffff;
    struct bflow *f = bpf_sk_storage_get(&flows, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
    if (f)
        f->segs = tp->data_segs_out;
    if (p)
        apply(sk, p);
}
SEC("struct_ops") void BPF_PROG(hk_event, struct sock *sk, enum tcp_ca_event ev) {
    if (ev == CA_EVENT_TX_START) {
        struct bpath *p = get(sk, 0);
        if (p)
            apply(sk, p);
    }
}
// The arguments changed in Linux 6.10; the loader tries both builds.
#ifdef BEFORE_6_10
SEC("struct_ops") void BPF_PROG(hk_main, struct sock *sk, const struct rate_sample *rs) {
#else
SEC("struct_ops") void BPF_PROG(hk_main, struct sock *sk, __u32 ack, int flag, const struct rate_sample *rs) {
#endif
    struct tcp_sock *tp = (struct tcp_sock *)sk;
    struct bpath *p = get(sk, 1);
    struct bflow *f = bpf_sk_storage_get(&flows, sk, 0, 0);
    if (!p || !f)
        return;
    __u64 now = bpf_ktime_get_ns();
    __u32 mss = tp->mss_cache, segs = tp->data_segs_out, d = segs - f->segs;
    f->segs = segs;
    __sync_fetch_and_add(&p->sent, (__u64)d * mss);
    if (rs->acked_sacked > 0)
        __sync_fetch_and_add(&p->del, (__u64)rs->acked_sacked * mss);
    if (rs->losses > 0)
        __sync_fetch_and_add(&p->lost, (__u64)rs->losses * mss);
    if (rs->rtt_us > 0) {
        __u32 r = rs->rtt_us;
        if (r < p->eprtt || !p->eprtt)
            p->eprtt = r;
        if (!p->minrtt || r <= p->minrtt) {
            p->minrtt = r;
            p->minrtt_at = now;
            p->nextmin = ~0u;
        } else if (r < p->nextmin)
            p->nextmin = r;
    }
    if (f->epoch != p->epoch && tp->write_seq - tp->snd_nxt > 0 &&
        (tp->packets_out > 8 || tp->packets_out * 2 > tp->snd_cwnd)) {
        f->epoch = p->epoch;
        __sync_fetch_and_add(&p->busy, 1);
    }
    __u64 s = p->start, dt = now - s, len = (__u64)p->minrtt * 1000;
    if (len < 4000000)
        len = 4000000;
    if (p->C) { // on a slow path a round trip has too few packets to count flows and losses
        __u64 many = (40 + 8 * (__u64)p->pbusy) * mss * SEC_NS / p->C;
        if (many > len)
            len = many < len * 4 ? many : len * 4;
    }
    if (!s)
        p->start = now;
    else if (dt >= len && __sync_bool_compare_and_swap(&p->start, s, now))
        roll(p, now, dt);
    apply(sk, p);
}
SEC("struct_ops") __u32 BPF_PROG(hk_ssthresh, struct sock *sk) {
    return 0x7fffffff;
}
SEC("struct_ops") __u32 BPF_PROG(hk_undo, struct sock *sk) {
    return ((struct tcp_sock *)sk)->snd_cwnd;
}
SEC("struct_ops") __u32 BPF_PROG(hk_sndbuf, struct sock *sk) {
    return 3;
}
// Asked before every transmission. A link that has filled 32 packets with more waiting is a bulk sender:
// count it now, not a round trip later, so links starting together share the rate at once.
SEC("struct_ops") __u32 BPF_PROG(hk_tso, struct sock *sk) {
    struct tcp_sock *tp = (struct tcp_sock *)sk;
    if (tp->packets_out > 32) {
        struct bflow *f = bpf_sk_storage_get(&flows, sk, 0, 0);
        struct bpath *p = f ? get(sk, 0) : 0;
        if (p && f->epoch != p->epoch && tp->write_seq - tp->snd_nxt > 0) {
            f->epoch = p->epoch;
            __sync_fetch_and_add(&p->busy, 1);
            apply(sk, p);
        }
    }
    return sk->sk_pacing_rate < 150000 ? 1 : 2;
}
SEC(".struct_ops")
struct tcp_congestion_ops hekaton = {
    .init = (void *)hk_init,
    .cwnd_event = (void *)hk_event,
    .cong_control = (void *)hk_main,
    .ssthresh = (void *)hk_ssthresh,
    .undo_cwnd = (void *)hk_undo,
    .sndbuf_expand = (void *)hk_sndbuf,
    .min_tso_segs = (void *)hk_tso,
    .name = "hekaton",
};
