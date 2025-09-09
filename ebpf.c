//go:build ignore

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// TASK_COMM_LEN is the max length of a process name in the kernel.
#define TASK_COMM_LEN 16

// Map to hold the single allowed TCP port. Key 0 -> port.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u16));
	__uint(max_entries, 1);
} port_map SEC(".maps");

// Map to hold the target process name. Key 0 -> process name.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, TASK_COMM_LEN);
	__uint(max_entries, 1);
} proc_map SEC(".maps");

char LICENSE[] SEC("license") = "GPL";

// Helper function to safely compare process names within the eBPF verifier's limits.
static __always_inline int comm_cmp(char *s1, char *s2) {
	#pragma unroll
	for (int i = 0; i < TASK_COMM_LEN; i++) {
		if (s1[i] != s2[i])
			return 1; // Not equal
		if (s1[i] == '\0')
			break; // End of string, equal so far
	}
	return 0; // Equal
}

// The main eBPF program attached to the cgroup.
// It returns 1 to allow the packet, or 0 to drop it.
SEC("cgroup/skb")
int cgroup_firewall(struct __sk_buff *skb) {
	char current_comm[TASK_COMM_LEN];
	__u32 key = 0;

	// Get the name of the process that generated this network packet.
	bpf_get_current_comm(&current_comm, sizeof(current_comm));

	// Look up the target process name from the map configured by the Go app.
	char *target_comm = bpf_map_lookup_elem(&proc_map, &key);
	if (!target_comm) {
		return 1; // If no process is configured, allow all traffic.
	}

	// If the current process is not our target, allow its traffic.
	if (comm_cmp(current_comm, target_comm) != 0) {
		return 1;
	}

	// --- From this point, we know it's our target process. ---
	// Now we must filter its traffic based on the port.

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	// --- Packet Parsing Logic ---
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end) return 1;

	if (eth->h_proto != bpf_htons(ETH_P_IP)) return 1; // Not IPv4, allow.

	struct iphdr *ip = data + sizeof(*eth);
	if ((void *)(ip + 1) > data_end) return 1;

	if (ip->protocol != IPPROTO_TCP) {
		// The target process is sending non-TCP traffic. Allow it.
		return 1;
	}

	struct tcphdr *tcp = (void *)ip + sizeof(*ip);
	if ((void *)(tcp + 1) > data_end) return 1;

	// Look up the allowed port from the map.
	__u16 *allowed_port = bpf_map_lookup_elem(&port_map, &key);
	if (!allowed_port) {
		return 0; // If no port is configured, block all TCP traffic for safety.
	}

	// Check both source and dest port to allow full, bidirectional communication.
	if (tcp->dest == bpf_htons(*allowed_port) || tcp->source == bpf_htons(*allowed_port)) {
		return 1; // Traffic is to/from the allowed port, so ALLOW it.
	}

	// It's the target process, sending a TCP packet, but NOT to/from the allowed port.
	// DROP the packet by returning 0.
	return 0;
}

