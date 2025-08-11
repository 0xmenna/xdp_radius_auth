// SPDX-License-Identifier: GPL-2.0
#include <linux/types.h>
#include <linux/bpf.h>
#include <stdbool.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/udp.h>

#include "xdp_common.h"

#define RAD_CODE_ACCESS_ACCEPT 2
#define RAD_CODE_ACCESS_REJECT 3
#define RAD_HDR_LEN 20
#define RAD_ATTR_USER_NAME 1
#define RAD_ATTR_TUNNEL_PGID 81
#define RADIUS_UDP_PORT 1812

#define TTL_NS (15ULL * 1000000000ULL)

static __always_inline struct udphdr *get_udp(void *data, void *end)
{
	struct ethhdr *eth = data;
	if (!ok(eth, end, sizeof(*eth)))
		return NULL;

	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return NULL;

	struct iphdr *ip = (void *)(eth + 1);
	if (!ok(ip, end, sizeof(*ip)))
		return NULL;

	int ihl = ip->ihl * 4;
	if (ihl < (int)sizeof(*ip))
		return NULL;

	if (ip->protocol != IPPROTO_UDP)
		return NULL;

	struct udphdr *udp = (void *)((char *)ip + ihl);
	if (!ok(udp, end, sizeof(*udp)))
		return NULL;

	return udp;
}

/* Parse decimal VLAN (1..4094) */
static __always_inline int parse_dec_vlan(const char *p, const char *end,
					  __u16 *out)
{
	__u32 v = 0;
	int seen = 0;

	for (int i = 0; i < 5; i++) {
		if (p + i >= end)
			break;

		char c = p[i];
		if (c < '0' || c > '9')
			break;

		// Accumulate digit
		v = v * 10 + (c - '0');
		seen = 1;

		if (v > 4094)
			break;
	}
	if (!seen || v < 1 || v > 4094)
		return -1;

	*out = (__u16)v;

	return 0;
}

SEC("xdp")
int xdp_radius_parse(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;

	struct udphdr *udp = get_udp(data, end);
	if (!udp)
		return XDP_PASS;

	if (udp->source != bpf_htons(RADIUS_UDP_PORT))
		return XDP_PASS;

	unsigned char *r = (void *)(udp + 1);
	if (!ok(r, end, RAD_HDR_LEN))
		return XDP_PASS;

	__u8 code = r[0];
	__u16 rlen = (__u16)(r[2] << 8 | r[3]);
	if (rlen < RAD_HDR_LEN)
		return XDP_PASS;

	unsigned char *ra = r + RAD_HDR_LEN, *rend = r + rlen;
	if (rend > (unsigned char *)end)
		return XDP_PASS;

	if (!(code == RAD_CODE_ACCESS_ACCEPT || code == RAD_CODE_ACCESS_REJECT))
		return XDP_PASS;

	// Extract User-Name and VLAN
	struct identity_key key = {0};
	int uname_len = 0;
	__u16 vlan = 0;
	int have_vlan = 0;

	for (int i = 0; i < 64; i++) { // defensive
		// Check that at least the Type and Length fields are present
		if (ra + 2 > rend)
			break;
		// Length must be at least 2 (Type + Length)
		__u8 at = ra[0], al = ra[1];
		if (al < 2)
			break;

		// Check that the entire attribute is present
		unsigned char *aval = ra + 2, *anext = ra + al;
		if (anext > rend)
			break;

		if (at == RAD_ATTR_USER_NAME && uname_len == 0) {
			int n = (int)(anext - aval);
			if (n > ID_MAX - 1)
				n = ID_MAX - 1;

			if (n > 0) {
				int copied = strcpy_bounded(key.id, ID_MAX,
							    aval, n, anext);
				if (copied > 0)
					uname_len = copied;
			}
		} else if (at == RAD_ATTR_TUNNEL_PGID && !have_vlan) {
			__u16 v = 0;
			if (parse_dec_vlan((const char *)aval,
					   (const char *)anext, &v) == 0) {
				vlan = v;
				have_vlan = 1;
			}
		}
		ra = anext;
	}

	if (uname_len == 0)
		return XDP_PASS;

	struct identity_val *iv = bpf_map_lookup_elem(&identity_map, &key);
	if (!iv)
		return XDP_PASS;

	__u64 now = bpf_ktime_get_ns();
	if (now - iv->ts_ns > TTL_NS) {
		// stale mapping; ignore
		return XDP_PASS;
	}

	struct auth_value val = {0};
	val.vlan_id = have_vlan ? vlan : 0;

	val.state = (code == RAD_CODE_ACCESS_ACCEPT) ? 1 : 0;
	val.applied = 0;
	val.ifindex = iv->ifindex;
	val.last_seen_ns = now;

	bpf_map_update_elem(&auth_map, iv->mac, &val, BPF_ANY);

	// cleanup: free identity after use
	bpf_map_delete_elem(&identity_map, &key);

	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
