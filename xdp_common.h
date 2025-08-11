#pragma once
#include <linux/types.h>
#include <stdbool.h>

/* Decision stored by xdp_radius for the userspace enforcer */
struct auth_value {
	__u16 vlan_id;	    /* VLAN from Tunnel-Private-Group-ID  */
	__u8 state;	    /* 1 = Access-Accept, 0 = Reject */
	__u8 applied;	    /* userspace flips to 1 after enforcement */
	__u32 ifindex;	    /* access port for this station */
	__u64 last_seen_ns; /* for housekeeping */
};

/* Supplicant Identity key */
#define ID_MAX 64
struct identity_key {
	char id[ID_MAX];
};

/* Value for identity map: who presented this identity recently */
struct identity_val {
	__u8 mac[6];
	__u32 ifindex;
	__u64 ts_ns;
};

/* identity -> {mac, ifindex, ts} */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct identity_key);
	__type(value, struct identity_val);
	__uint(max_entries, 1024);
	__uint(pinning, LIBBPF_PIN_BY_NAME); /* /sys/fs/bpf/identity_map */
} identity_map SEC(".maps");

/* mac -> {vlan, state, applied, ifindex, ts} (used here only to flip state on
 * Logoff) */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, __u8[6]);
	__type(value, struct auth_value);
	__uint(max_entries, 1024);
	__uint(pinning, LIBBPF_PIN_BY_NAME); /* /sys/fs/bpf/auth_map */
} auth_map SEC(".maps");

/* Bounds check helper */
static __always_inline bool ok(const void *p, const void *end, __u64 sz)
{
	return (const void *)((const char *)p + sz) <= end;
}

/* Fixed 6-byte MAC copy */
static __always_inline int maccpy(__u8 dst[6], const __u8 *src, void *end)
{
	if (!ok(src, end, 6))
		return -1;

	for (int i = 0; i < 6; i++)
		dst[i] = src[i];

	return 0;
}

/* Variable-length string copy with constant upper bound */
static __always_inline int strcpy_bounded(char *dst, int dst_cap,
					  const __u8 *src, int n, void *end)
{

	if (dst_cap <= 0 || n <= 0)
		return -1;

	if (n > dst_cap - 1)
		n = dst_cap - 1;
	if (!ok(src, end, n))
		return -1;

	for (int i = 0; i < ID_MAX - 1; i++) {
		if (i >= n)
			break;
		dst[i] = src[i];
	}
	dst[n] = '\0';

	return n;
}
