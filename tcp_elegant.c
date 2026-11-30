#include <linux/mm.h>
#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/bitops.h>
#include <linux/math64.h>
#include <linux/version.h>
#include <net/tcp.h>
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 0, 0)
#define tcp_snd_cwnd(tp)		((tp)->snd_cwnd)
#define tcp_snd_cwnd_set(tp, val)	((tp)->snd_cwnd = (val))
#endif
/* The politeness knob. The gate cuts and blocks growth when the average
 * delay exceeds base >> this. 3 is the scavenger profile this module was
 * measured as; 2 is the daily profile, and analysis 21 prices it.
 */
#define ELEGANT_DELAY_SHIFT	3
#define ELEGANT_MD_SCALE	3
#define ELEGANT_SCALE		3
#define ELEGANT_UNIT		(1 << ELEGANT_SCALE)
#define ELEGANT_UNIT_SQ_SHIFT	(2 * ELEGANT_SCALE)
#define ELEGANT_RATIO_MAX	(8 * ELEGANT_UNIT)
#define BW_SCALE	24
#define BW_UNIT		(1 << BW_SCALE)
#define FILTER_RESET_JIFFIES	(5 * HZ)
#define FILTER_ROUND_THRESH	6
/* Below this many packets over ssthresh, shed 1 per RTT.
 * A larger gap is a high-BDP overshoot: apply ssthresh in one step.
 */
#define ELEGANT_FAST_CUT_PKTS	32
/* Rounds the re-base rule is locked out for once loss falsifies a base. */
#define ELEGANT_LOCK_ROUNDS		32
/* Rounds to wait after a cut before judging whether it drained. */
#define ELEGANT_PROBE_WAIT		2
/* Consecutive absorbed cuts before the delay gate is suspended. */
#define ELEGANT_FUTILE_MAX		2
/* Rounds the gate stays suspended once cuts prove absorbed. */
#define ELEGANT_GATE_OFF		16
/* Loss above delivered >> this shift means the growth was wasted. */
#define ELEGANT_PAID_SHIFT		6
/* Rounds the detector stands down after an unpaid suspension. */
#define ELEGANT_COOL_ROUNDS		64
struct elegant {
	u32 rtt_hi[2];
	u32 bw_hi[2];
	u32 base_rtt;
	u32 rtt_curr;
	u32 rtt_round_min;
	u32 ratio;
	u32 round;
	u32 next_rtt_delivered;
	u32 prior_cwnd;
	u32 credit;
	u32 last_cwnd;
	u32 pipe_hi[2];
	u32 filter_stamp;
	u32 probe_da;
	u32 probe_cwnd;
	u32 probe_cut;
	u32 off_deliv;
	u32 off_lost;
	u8  rebase_lock;
	u8  cool;
	u8  probe_wait;
	u8  futile;
	u8  gate_off;
};

static u32 elegant_min_rtt(const struct sock *sk)
{
	const struct elegant *ca = inet_csk_ca(sk);
	return ca->base_rtt;
}
static u32 elegant_max_rtt(const struct elegant *ca)
{
	return max(ca->rtt_hi[0], ca->rtt_hi[1]);
}
static u32 elegant_max_bw(const struct sock *sk)
{
	const struct elegant *ca = inet_csk_ca(sk);
	return max(ca->bw_hi[0], ca->bw_hi[1]);
}
static void elegant_advance_filters(struct sock *sk)
{
	struct elegant *ca = inet_csk_ca(sk);
	ca->filter_stamp = tcp_jiffies32;
	ca->round = 0;
	if (ca->bw_hi[1]) {
		ca->bw_hi[0] = ca->bw_hi[1];
		ca->bw_hi[1] = 0;
	}
	if (ca->rtt_hi[1]) {
		ca->rtt_hi[0] = ca->rtt_hi[1];
		ca->rtt_hi[1] = 0;
	}
	if (ca->pipe_hi[1]) {
		ca->pipe_hi[0] = ca->pipe_hi[1];
		ca->pipe_hi[1] = 0;
	}
}
static u32 elegant_avg_delay(const struct sock *sk)
{
	u32 base = elegant_min_rtt(sk);
	u32 srtt = tcp_sk(sk)->srtt_us >> 3;
	if (!base || srtt <= base)
		return 0;
	return srtt - base;
}
static u32 elegant_max_delay(const struct sock *sk)
{
	const struct elegant *ca = inet_csk_ca(sk);
	u32 base = elegant_min_rtt(sk);
	u32 peak = elegant_max_rtt(ca);
	if (!base || peak <= base)
		return 0;
	return peak - base;
}
static bool elegant_delay_stale(const struct sock *sk)
{
	u32 dm = elegant_max_delay(sk);
	return dm && elegant_avg_delay(sk) >= dm - dm / 5;
}
static u32 elegant_bw_sample(const struct rate_sample *rs)
{
	u64 bw;
	if (rs->interval_us <= 0 || rs->delivered <= 0)
		return 0;
	bw = DIV_ROUND_UP_ULL((u64)rs->delivered * BW_UNIT, rs->interval_us);
	return min_t(u64, bw, U32_MAX);
}
static u32 elegant_pipe(const struct sock *sk)
{
	const struct elegant *ca = inet_csk_ca(sk);
	return max(ca->pipe_hi[0], ca->pipe_hi[1]);
}
static u32 elegant_bdp(const struct sock *sk)
{
	u32 bw = elegant_max_bw(sk);
	u32 rtt = elegant_min_rtt(sk);
	u32 pipe = elegant_pipe(sk);
	u64 bdp;
	if (!bw || !rtt)
		return pipe ? max(pipe, 2U) : 0;
	bdp = ((u64)bw * rtt) >> BW_SCALE;

	if ((u64)pipe > bdp)
		bdp = pipe;
	return (u32)clamp_t(u64, bdp, 2, U32_MAX);
}
static u64 fast_sqrt(u64 x)
{
	u64 result = 0;
	u64 bit;
	if (x < 2)
		return x;
	bit = 1ULL << ((fls64(x) - 1) & ~1U);
	while (bit) {
		if (x >= result + bit) {
			x -= result + bit;
			result = (result >> 1) + bit;
		} else {
			result >>= 1;
		}
		bit >>= 2;
	}
	return result;
}
/* Knee is 1.125 BDP. The 7/8 cut still applies when BDP is unknown. */
static u32 elegant_ssthresh_target(struct sock *sk)
{
	u32 cwnd = tcp_snd_cwnd(tcp_sk(sk));
	u32 cut = cwnd - (cwnd >> ELEGANT_MD_SCALE);
	u32 bdp = elegant_bdp(sk);
	if (bdp) {
		cut = min(cut, bdp + (bdp >> 3));
		cut = max(cut, min(bdp >> 2, cwnd));
	}
	return max(cut, 2U);
}

static u32 elegant_fast_gap(u32 target)
{
	return max_t(u32, ELEGANT_FAST_CUT_PKTS, target >> 1);
}

static void elegant_credit_earn(struct sock *sk)
{
	struct elegant *ca = inet_csk_ca(sk);
	u32 cwnd = tcp_snd_cwnd(tcp_sk(sk));
	if (cwnd > ca->last_cwnd)
		ca->credit = min(ca->credit + (cwnd - ca->last_cwnd), cwnd);
}
static u32 elegant_credit_spend(struct sock *sk, u32 want)
{
	struct elegant *ca = inet_csk_ca(sk);
	u32 step = min(want, ca->credit);
	ca->credit -= step;
	return step;
}

static void elegant_apply_ssthresh(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	u32 cwnd = tcp_snd_cwnd(tp);
	u32 target = elegant_ssthresh_target(sk);
	u32 drop;
	if (cwnd <= target)
		return;
	tp->snd_ssthresh = min(tp->snd_ssthresh, target);
	drop = cwnd - target;

	if (drop <= elegant_fast_gap(target))
		drop = max(1U, drop >> 3);
	drop = elegant_credit_spend(sk, drop);
	tcp_snd_cwnd_set(tp, max(cwnd - drop, 4U));
}
static u32 elegant_wwf_ratio(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct elegant *ca = inet_csk_ca(sk);
	u32 rtt_curr = ca->rtt_curr ? ca->rtt_curr : (tp->srtt_us >> 3);
	u32 rtt_max = elegant_max_rtt(ca);
	u32 ratio;
	u64 sq;
	if (ca->ratio)
		return ca->ratio;
	if (!rtt_curr || rtt_max <= rtt_curr) {
		ratio = ELEGANT_UNIT;
	} else {
		sq = DIV_ROUND_UP_ULL((u64)rtt_max << ELEGANT_UNIT_SQ_SHIFT,
				      rtt_curr);
		ratio = (u32)fast_sqrt(sq + 1);
		ratio = clamp_t(u32, ratio, ELEGANT_UNIT, ELEGANT_RATIO_MAX);
	}
	ca->ratio = ratio;
	return ratio;
}

static void elegant_ss_knee(struct sock *sk, const struct rate_sample *rs)
{
	struct tcp_sock *tp = tcp_sk(sk);
	u32 base = elegant_min_rtt(sk);
	if (!tcp_in_slow_start(tp) || !base || rs->rtt_us <= 0)
		return;
	if ((u32)rs->rtt_us <= base + (base >> 3))
		return;
	/* Full pipe. Hand the window to the WWF law where it stands: the
	 * delay gate owns it from here, so nothing is cut here.
	 */
	tp->snd_ssthresh = tcp_snd_cwnd(tp);
}

static u32 elegant_fresh_delay(const struct sock *sk)
{
	const struct elegant *ca = inet_csk_ca(sk);
	u32 base = elegant_min_rtt(sk);
	u32 cur = ca->rtt_round_min ? ca->rtt_round_min : ca->rtt_curr;

	if (!cur)
		cur = tcp_sk(sk)->srtt_us >> 3;
	if (!base || cur <= base)
		return 0;
	return cur - base;
}
static void elegant_cong_avoid(struct sock *sk, const struct rate_sample *rs)
{
	struct tcp_sock *tp = tcp_sk(sk);
	u32 acked = rs->acked_sacked;
	u32 cwnd, wwf;
	if (!acked || !tcp_is_cwnd_limited(sk))
		return;
	elegant_ss_knee(sk, rs);
	if (tcp_in_slow_start(tp)) {
		acked = tcp_slow_start(tp, acked);
		if (!acked)
			return;
	}
	{
		const struct elegant *ca = inet_csk_ca(sk);
		u32 base = elegant_min_rtt(sk);
		u32 da = elegant_fresh_delay(sk);

		if (base && da > (base >> ELEGANT_DELAY_SHIFT) &&
		    !ca->gate_off)
			return;
	}
	cwnd = tcp_snd_cwnd(tp);
	wwf = ((u32)fast_sqrt(cwnd) * elegant_wwf_ratio(sk)) >> ELEGANT_SCALE;
	wwf = max(wwf, 1U);
	tcp_cong_avoid_ai(tp, cwnd, min_t(u64, (u64)wwf * acked, U32_MAX));
}
static void elegant_save_cwnd(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct elegant *ca = inet_csk_ca(sk);
	if (inet_csk(sk)->icsk_ca_state < TCP_CA_Recovery &&
	    !tcp_in_slow_start(tp))
		ca->prior_cwnd = tcp_snd_cwnd(tp);
	else
		ca->prior_cwnd = max(ca->prior_cwnd, tcp_snd_cwnd(tp));
}


static void elegant_recovery_cwnd(struct sock *sk, const struct rate_sample *rs)
{
	struct tcp_sock *tp = tcp_sk(sk);
	u32 cwnd = tcp_snd_cwnd(tp);
	u32 pipe = elegant_pipe(sk);
	if (rs->losses > 0)
		cwnd = max_t(s32, (s32)cwnd - rs->losses, 1);
	if (pipe && inet_csk(sk)->icsk_ca_state >= TCP_CA_Recovery) {
		u32 under = min(pipe, tcp_packets_in_flight(tp) + rs->acked_sacked);
		if (cwnd > under)
			cwnd = under;
	}
	tcp_snd_cwnd_set(tp, min(max(cwnd, 2U), tp->snd_cwnd_clamp));
}
static u32 tcp_elegant_ssthresh(struct sock *sk)
{
	elegant_save_cwnd(sk);
	return elegant_ssthresh_target(sk);
}
static u32 tcp_elegant_undo_cwnd(struct sock *sk)
{
	struct elegant *ca = inet_csk_ca(sk);
	return max(tcp_snd_cwnd(tcp_sk(sk)), ca->prior_cwnd);
}
static void elegant_slow_start_exit(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct elegant *ca = inet_csk_ca(sk);
	u32 base = elegant_min_rtt(sk);
	u32 bdp = elegant_bdp(sk);
	if (!tcp_in_slow_start(tp) || !base || !bdp ||
	    elegant_avg_delay(sk) < base) {
		return;
	}
	/* Full pipe: threshold is the knee, not 3/4 of the inflated window. */
	tp->snd_ssthresh = min_t(u32, tp->snd_ssthresh,
				 elegant_ssthresh_target(sk));
	elegant_apply_ssthresh(sk);
}

static bool elegant_base_wrong(const struct sock *sk)
{
	u32 bw = elegant_max_bw(sk);
	u32 srtt = tcp_sk(sk)->srtt_us >> 3;
	u64 pipe_now;
	if (!bw || !srtt)
		return false;
	pipe_now = ((u64)bw * srtt) >> BW_SCALE;
	return (u64)tcp_snd_cwnd(tcp_sk(sk)) < pipe_now - (pipe_now >> 1);
}

static void elegant_rebase(struct sock *sk)
{
	struct elegant *ca = inet_csk_ca(sk);
	if (ca->rebase_lock || ca->rtt_curr <= ca->base_rtt)
		return;
	ca->base_rtt = ca->rtt_curr;
}

static void elegant_rebase_fail(struct sock *sk)
{
	struct elegant *ca = inet_csk_ca(sk);
	u32 floor = tcp_min_rtt(tcp_sk(sk));
	if (!floor || ca->base_rtt <= floor)
		return;
	ca->base_rtt = floor;
	ca->rebase_lock = ELEGANT_LOCK_ROUNDS;
}

static bool elegant_cut_drained(const struct sock *sk, u32 da)
{
	const struct elegant *ca = inet_csk_ca(sk);
	u32 pipe = elegant_pipe(sk);
	u32 srtt = tcp_sk(sk)->srtt_us >> 3;
	u64 got, want;

	if (!ca->probe_cut || !pipe || !srtt)
		return true;	/* nothing was cut: conclude nothing */
	if (da >= ca->probe_da)
		return false;
	/* One pipe of packets is one srtt of delay, so probe_cut packets
	 * should have removed probe_cut * srtt / pipe of it. Half that
	 * counts as drained; less means a competitor absorbed the cut.
	 */
	got = (u64)(ca->probe_da - da) * pipe;
	want = ((u64)ca->probe_cut * srtt) >> 1;
	return got >= want;
}

static void elegant_suspend_judge(struct sock *sk)
{
	struct elegant *ca = inet_csk_ca(sk);
	u32 deliv = tcp_sk(sk)->delivered - ca->off_deliv;

	if (deliv && ca->off_lost > (deliv >> ELEGANT_PAID_SHIFT))
		ca->cool = ELEGANT_COOL_ROUNDS;
}

static void elegant_probe_judge(struct sock *sk, u32 da)
{
	struct elegant *ca = inet_csk_ca(sk);

	if (ca->gate_off) {
		if (--ca->gate_off == 0)
			elegant_suspend_judge(sk);
		return;
	}
	if (ca->cool) {
		ca->cool--;
		ca->futile = 0;
		return;
	}
	if (!ca->probe_wait || --ca->probe_wait)
		return;
	if (elegant_cut_drained(sk, da)) {
		ca->futile = 0;
		return;
	}
	if (++ca->futile >= ELEGANT_FUTILE_MAX) {
		ca->futile = 0;
		ca->gate_off = ELEGANT_GATE_OFF;
		ca->off_deliv = tcp_sk(sk)->delivered;
		ca->off_lost = 0;
	}
}
static void elegant_round(struct sock *sk, const struct rate_sample *rs)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct elegant *ca = inet_csk_ca(sk);
	if (rs->interval_us <= 0 ||
	    before(rs->prior_delivered, ca->next_rtt_delivered))
		return;
	ca->next_rtt_delivered = tp->delivered;
	ca->round++;
	if (ca->rebase_lock)
		ca->rebase_lock--;
	ca->ratio = 0;
	elegant_credit_earn(sk);
	if (ca->rtt_round_min) {
		ca->rtt_curr = ca->rtt_round_min;
		ca->rtt_round_min = 0;
	}
	{
		u32 base = elegant_min_rtt(sk);
		u32 da = elegant_fresh_delay(sk);
		u32 cwnd = tcp_snd_cwnd(tp);
		elegant_probe_judge(sk, da);
		if (base && da > (base >> ELEGANT_DELAY_SHIFT) && cwnd > 4 &&
		    !tcp_in_slow_start(tp)) {
			if (elegant_base_wrong(sk)) {
				elegant_rebase(sk);
			} else if (!ca->gate_off) {
				elegant_apply_ssthresh(sk);
				ca->probe_cwnd = cwnd;
				ca->probe_cut = cwnd - tcp_snd_cwnd(tp);
				ca->probe_da = da;
				ca->probe_wait = ELEGANT_PROBE_WAIT;
			}
		} else if (base && da <= (base >> 5) && !tcp_in_slow_start(tp)) {
			u32 want = min(ca->prior_cwnd, elegant_pipe(sk));
			if (cwnd < want)
				tcp_snd_cwnd_set(tp,
					cwnd + ((want - cwnd) >> 3));
		}
	}
	elegant_slow_start_exit(sk);
	ca->last_cwnd = tcp_snd_cwnd(tp);
	if (after(tcp_jiffies32, ca->filter_stamp + FILTER_RESET_JIFFIES) ||
	    (ca->round >= FILTER_ROUND_THRESH && elegant_delay_stale(sk)))
		elegant_advance_filters(sk);
}
static void tcp_elegant_cong_control(struct sock *sk, const struct rate_sample *rs)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct elegant *ca = inet_csk_ca(sk);
	u32 bw;
	bw = elegant_bw_sample(rs);
	if (bw && (!rs->is_app_limited || bw > elegant_max_bw(sk)))
		ca->bw_hi[1] = max(bw, ca->bw_hi[1]);
	if (rs->rtt_us > 0 &&
	    (!rs->is_ack_delayed || tcp_in_slow_start(tp))) {
		u32 rtt_us = max_t(u32, (u32)rs->rtt_us, 1U);
		u32 pbase;
		/* Downward is always evidence: an RTT below every one seen
		 * cannot contain a queue. Upward is a judgment, and it is
		 * taken once per round in elegant_round().
		 */
		if (!ca->base_rtt || rtt_us < ca->base_rtt)
			ca->base_rtt = rtt_us;
		pbase = elegant_min_rtt(sk);
		ca->rtt_round_min = ca->rtt_round_min ?
			min(ca->rtt_round_min, rtt_us) : rtt_us;
		ca->rtt_hi[1] = max(ca->rtt_hi[1], rtt_us);
		/* Queue empty: inflight is the pipe, measured not estimated. */
		if (pbase && rtt_us <= pbase + (pbase >> 3) &&
		    rs->prior_in_flight > ca->pipe_hi[1])
			ca->pipe_hi[1] = rs->prior_in_flight;
	}
	if (rs->losses > 0) {
		if (ca->gate_off)
			ca->off_lost += rs->losses;
		elegant_rebase_fail(sk);
	}
	elegant_round(sk, rs);
	elegant_recovery_cwnd(sk, rs);
	elegant_cong_avoid(sk, rs);
}
static void tcp_elegant_set_state(struct sock *sk, u8 new_state)
{
	struct elegant *ca = inet_csk_ca(sk);
	if (new_state == TCP_CA_Loss)
		ca->ratio = 0;
}
static void elegant_init(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct elegant *ca = inet_csk_ca(sk);
	memset(ca, 0, sizeof(*ca));
	ca->next_rtt_delivered = tp->delivered;
	ca->prior_cwnd = tcp_snd_cwnd(tp);
	ca->filter_stamp = tcp_jiffies32;
	cmpxchg(&sk->sk_pacing_status, SK_PACING_NONE, SK_PACING_NEEDED);
}
static struct tcp_congestion_ops tcp_elegant __read_mostly = {
	.name		= "elegant",
	.owner		= THIS_MODULE,
	.init		= elegant_init,
	.ssthresh	= tcp_elegant_ssthresh,
	.undo_cwnd	= tcp_elegant_undo_cwnd,
	.cong_control	= tcp_elegant_cong_control,
	.set_state	= tcp_elegant_set_state,
};
static int __init elegant_register(void)
{
	BUILD_BUG_ON(sizeof(struct elegant) > ICSK_CA_PRIV_SIZE);
	return tcp_register_congestion_control(&tcp_elegant);
}
static void __exit elegant_unregister(void)
{
	tcp_unregister_congestion_control(&tcp_elegant);
}
module_init(elegant_register);
module_exit(elegant_unregister);

MODULE_AUTHOR("benhoklfai@gmail.com");
MODULE_DESCRIPTION("Elegant TCP");
