// SPDX-License-Identifier: GPL-2.0
#include <linux/types.h>
#include <linux/bpf.h>
#include <stdbool.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <linux/if_ether.h>

#include "xdp_common.h"

#define ETH_P_EAPOL 0x888E
#define EAPOL_TYPE_EAP_PACKET 0
#define EAPOL_TYPE_LOGOFF 2

#define TTL_NS (10ULL * 1000000000ULL) /* identity claim valid for 10s */

struct eapol_hdr {
	__u8 ver, type;
	__be16 len;
} __attribute__((packed));

struct eap_hdr {
	__u8 code, id;
	__be16 len;
} __attribute__((packed));

struct eap_id_t {
	__u8 type; /* 1 = Identity */
} __attribute__((packed));

SEC("xdp")
int xdp_eap_identity(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;

	struct ethhdr *eth = data;
	if (!ok(eth, end, sizeof(*eth)))
		return XDP_PASS;

	if (eth->h_proto != bpf_htons(ETH_P_EAPOL))
		return XDP_PASS;

	struct eapol_hdr *eol = (void *)(eth + 1);
	if (!ok(eol, end, sizeof(*eol)))
		return XDP_PASS;

	/* -------- Deauth: EAPOL-Logoff --------
	   Only flip state=0.
	 */
	if (eol->type == EAPOL_TYPE_LOGOFF) {
		__u8 mac_key[6];
		if (maccpy(mac_key, eth->h_source, end) < 0)
			return XDP_PASS;

		struct auth_value *av = bpf_map_lookup_elem(&auth_map, mac_key);
		if (av) {
			av->state = 0; /* signal revoke */
			av->last_seen_ns = bpf_ktime_get_ns();
		}

		return XDP_PASS;
	}

	if (eol->type != EAPOL_TYPE_EAP_PACKET)
		return XDP_PASS;

	struct eap_hdr *eap = (void *)(eol + 1);
	if (!ok(eap, end, sizeof(*eap)))
		return XDP_PASS;

	/* 1=Request, 2=Response */
	if (eap->code != 2)
		return XDP_PASS;

	struct eap_id_t *eid = (void *)(eap + 1);
	if (!ok(eid, end, sizeof(*eid)))
		return XDP_PASS;

	if (eid->type != 1 /* Identity */)
		return XDP_PASS;

	__u16 eap_len = bpf_ntohs(eap->len);
	int id_len = (int)eap_len - (int)sizeof(*eap) -
		     1; /* payload minus 1-byte type */
	if (id_len <= 0)
		return XDP_PASS;

	unsigned char *id_ptr = (unsigned char *)(eid + 1);
	if (!ok(id_ptr, end, id_len))
		return XDP_PASS;

	struct identity_key key = {};
	if (strcpy_bounded(key.id, ID_MAX, id_ptr, id_len, end) < 0)
		return XDP_PASS;

	__u64 now = bpf_ktime_get_ns();
	struct identity_val *old_id = bpf_map_lookup_elem(&identity_map, &key);
	if (old_id) {
		/* Keep first claimant for TTL to avoid flipping between ports
		 */
		if (now - old_id->ts_ns < TTL_NS)
			return XDP_PASS;
	}

	struct identity_val val = {.ifindex = (__u32)ctx->ingress_ifindex,
				   .ts_ns = now};
	if (maccpy(val.mac, eth->h_source, end) < 0)
		return XDP_PASS;

	bpf_map_update_elem(&identity_map, &key, &val, BPF_ANY);

	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
