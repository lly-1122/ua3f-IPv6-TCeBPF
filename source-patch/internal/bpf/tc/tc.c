// +build ignore

#include <linux/bpf.h>
#include <linux/pkt_cls.h>

#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ppp_defs.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#ifndef PPP_IPV6
#define PPP_IPV6 0x0057
#endif

#ifndef ETH_P_8021Q
#define ETH_P_8021Q 0x8100
#endif

#ifndef ETH_P_8021AD
#define ETH_P_8021AD 0x88A8
#endif

#define MAX_TCP_OPT_LEN 40
#define MAX_IPV6_EXT_HDRS 6
#define MAX_HDR_OFF 1024
#define MAX_LINEAR_PULL (MAX_HDR_OFF + 64)
#define IP_TTL_DEFAULT 64
#define IP_TTL_MIN 10

volatile const __u8 target_ttl = IP_TTL_DEFAULT;

struct vlan_hdr {
    __be16 h_vlan_TCI;
    __be16 h_vlan_encapsulated_proto;
};

struct pppoe_hdr {
    __u8 ver_type;
    __u8 code;
    __be16 sid;
    __be16 length;
} __attribute__((packed));

struct ipv6_ext_hdr {
    __u8 nexthdr;
    __u8 hdrlen;
};

struct ipv6_frag_hdr {
    __u8 nexthdr;
    __u8 reserved;
    __be16 frag_off;
    __be32 identification;
};

static __always_inline int ensure_linear(struct __sk_buff* skb, __u32 needed)
{
    if (needed > MAX_LINEAR_PULL)
        return -1;

    void* data = (void*)(long)skb->data;
    void* data_end = (void*)(long)skb->data_end;

    if ((void*)((__u8*)data + needed) <= data_end)
        return 0;

    if (needed > skb->len)
        return -1;

    if (bpf_skb_pull_data(skb, needed) < 0)
        return -1;

    return 0;
}

static __always_inline int is_eth_padded_len(__u32 skb_len)
{
    // Minimum Ethernet frame without FCS is 60 bytes (+4/+8 with 1 or 2 VLAN tags).
    return skb_len == 60 || skb_len == 64 || skb_len == 68;
}

static __always_inline int is_valid_ipv4_hdr(struct __sk_buff* skb, __u32 l2_off,
    const struct iphdr* ip, int allow_eth_pad)
{
    if (ip->version != 4 || ip->ihl < 5)
        return 0;

    __u32 ip_hlen = (__u32)ip->ihl * 4;
    __u32 tot_len = bpf_ntohs(ip->tot_len);

    if (tot_len == 0)
        return skb->len > 65535;

    if (tot_len < ip_hlen || l2_off + tot_len > skb->len)
        return 0;

    if (l2_off + tot_len == skb->len)
        return 1;

    return allow_eth_pad && is_eth_padded_len(skb->len);
}

static __always_inline int is_valid_ipv6_hdr(struct __sk_buff* skb, __u32 l2_off,
    const struct ipv6hdr* ip6)
{
    if (ip6->version != 6)
        return 0;

    __u32 plen = bpf_ntohs(ip6->payload_len);
    __u32 hdr_end = l2_off + sizeof(struct ipv6hdr);

    if (plen == 0) {
        if (hdr_end == skb->len)
            return 1;
        return skb->len > 65535 && ip6->nexthdr == IPPROTO_HOPOPTS;
    }

    if (hdr_end + plen > skb->len)
        return 0;

    return hdr_end + plen == skb->len;
}

static __noinline int parse_l2(struct __sk_buff* skb, __u32* off, __u16* proto)
{
    // Try Ethernet (+ optional VLAN / PPPoE) first, requiring L3 header length
    // consistency so neither Ethernet frames with dst MAC 0x45..0x4f / 0x60..0x6f
    // nor raw L3 packets whose source IP bytes happen to contain 0x0800/0x86dd
    // are misclassified.
    if (ensure_linear(skb, sizeof(struct ethhdr)) == 0) {
        void* data = (void*)(long)skb->data;
        void* data_end = (void*)(long)skb->data_end;
        struct ethhdr* eth = (struct ethhdr*)data;

        if ((void*)(eth + 1) <= data_end) {
            __u16 h_proto = bpf_ntohs(eth->h_proto);
            __u32 l2_off = sizeof(*eth);

            int vlan_ok = 1;
            #pragma unroll
            for (int v = 0; v < 2; v++) {
                if (h_proto != ETH_P_8021Q && h_proto != ETH_P_8021AD)
                    break;
                if (ensure_linear(skb, l2_off + sizeof(struct vlan_hdr)) < 0) {
                    vlan_ok = 0;
                    break;
                }
                data = (void*)(long)skb->data;
                data_end = (void*)(long)skb->data_end;
                struct vlan_hdr* vh = (struct vlan_hdr*)((__u8*)data + l2_off);
                if ((void*)(vh + 1) > data_end) {
                    vlan_ok = 0;
                    break;
                }
                h_proto = bpf_ntohs(vh->h_vlan_encapsulated_proto);
                l2_off += sizeof(*vh);
            }

            if (!vlan_ok)
                h_proto = 0;

            if (h_proto == ETH_P_IP) {
                if (ensure_linear(skb, l2_off + sizeof(struct iphdr)) == 0) {
                    data = (void*)(long)skb->data;
                    data_end = (void*)(long)skb->data_end;
                    struct iphdr* ip = (struct iphdr*)((__u8*)data + l2_off);
                    if ((void*)(ip + 1) <= data_end && is_valid_ipv4_hdr(skb, l2_off, ip, 1)) {
                        *proto = ETH_P_IP;
                        *off = l2_off;
                        return 0;
                    }
                }
            } else if (h_proto == ETH_P_IPV6) {
                if (ensure_linear(skb, l2_off + sizeof(struct ipv6hdr)) == 0) {
                    data = (void*)(long)skb->data;
                    data_end = (void*)(long)skb->data_end;
                    struct ipv6hdr* ip6 = (struct ipv6hdr*)((__u8*)data + l2_off);
                    if ((void*)(ip6 + 1) <= data_end && is_valid_ipv6_hdr(skb, l2_off, ip6)) {
                        *proto = ETH_P_IPV6;
                        *off = l2_off;
                        return 0;
                    }
                }
            } else if (h_proto == ETH_P_PPP_SES) {
                if (ensure_linear(skb, l2_off + sizeof(struct pppoe_hdr) + 2) == 0) {
                    data = (void*)(long)skb->data;
                    data_end = (void*)(long)skb->data_end;
                    __u8* cursor = (__u8*)data;

                    struct pppoe_hdr* pppoe = (struct pppoe_hdr*)(cursor + l2_off);
                    if ((void*)(pppoe + 1) <= data_end && pppoe->ver_type == 0x11 && pppoe->code == 0) {
                        __u32 ppp_len = bpf_ntohs(pppoe->length);
                        l2_off += sizeof(*pppoe);
                        if (ppp_len >= 2 && l2_off + ppp_len <= skb->len &&
                            (void*)(cursor + l2_off + 2) <= data_end) {
                            // PPP protocol field can be 1 byte (PFC) or 2 bytes.
                            __u8 ppp0 = *(cursor + l2_off);
                            __u16 ppp_proto = 0;

                            if (ppp0 & 0x01) {
                                ppp_proto = ppp0;
                                l2_off += 1;
                            } else {
                                __u8 ppp1 = *(cursor + l2_off + 1);
                                ppp_proto = ((__u16)ppp0 << 8) | ppp1;
                                l2_off += 2;
                            }

                            if (ppp_proto == PPP_IP) {
                                if (ensure_linear(skb, l2_off + sizeof(struct iphdr)) == 0) {
                                    data = (void*)(long)skb->data;
                                    data_end = (void*)(long)skb->data_end;
                                    struct iphdr* ip = (struct iphdr*)((__u8*)data + l2_off);
                                    if ((void*)(ip + 1) <= data_end && is_valid_ipv4_hdr(skb, l2_off, ip, 1)) {
                                        *proto = ETH_P_IP;
                                        *off = l2_off;
                                        return 0;
                                    }
                                }
                            } else if (ppp_proto == PPP_IPV6) {
                                if (ensure_linear(skb, l2_off + sizeof(struct ipv6hdr)) == 0) {
                                    data = (void*)(long)skb->data;
                                    data_end = (void*)(long)skb->data_end;
                                    struct ipv6hdr* ip6 = (struct ipv6hdr*)((__u8*)data + l2_off);
                                    if ((void*)(ip6 + 1) <= data_end && is_valid_ipv6_hdr(skb, l2_off, ip6)) {
                                        *proto = ETH_P_IPV6;
                                        *off = l2_off;
                                        return 0;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Some tc paths (for example PPP/PPPoX/TUN style devices) provide L3
    // packets directly without an Ethernet header.
    if (skb->protocol == bpf_htons(ETH_P_IP)) {
        if (ensure_linear(skb, sizeof(struct iphdr)) == 0) {
            void* data = (void*)(long)skb->data;
            void* data_end = (void*)(long)skb->data_end;
            struct iphdr* l3_ip = (struct iphdr*)data;
            if ((void*)(l3_ip + 1) <= data_end && is_valid_ipv4_hdr(skb, 0, l3_ip, 0)) {
                *proto = ETH_P_IP;
                *off = 0;
                return 0;
            }
        }
    } else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
        if (ensure_linear(skb, sizeof(struct ipv6hdr)) == 0) {
            void* data = (void*)(long)skb->data;
            void* data_end = (void*)(long)skb->data_end;
            struct ipv6hdr* l3_ip6 = (struct ipv6hdr*)data;
            if ((void*)(l3_ip6 + 1) <= data_end && is_valid_ipv6_hdr(skb, 0, l3_ip6)) {
                *proto = ETH_P_IPV6;
                *off = 0;
                return 0;
            }
        }
    }

    return -1;
}

static __always_inline int parse_ipv4_l4(struct __sk_buff* skb, __u32* off, __u8 expected_proto)
{
    __u32 cur_off = *off;
    if (cur_off > MAX_HDR_OFF)
        return -1;

    if (ensure_linear(skb, cur_off + sizeof(struct iphdr)) < 0)
        return -1;

    void* data = (void*)(long)skb->data;
    void* data_end = (void*)(long)skb->data_end;
    __u8* cursor = (__u8*)data;

    struct iphdr* ip = (struct iphdr*)(cursor + cur_off);
    if ((void*)(ip + 1) > data_end)
        return -1;

    if (ip->version != 4)
        return -1;

    __u32 ip_hlen = (__u32)ip->ihl * 4;
    if (ip_hlen < sizeof(*ip) || ip_hlen > 60)
        return -1;

    if (cur_off + ip_hlen > MAX_HDR_OFF || cur_off + ip_hlen > skb->len)
        return -1;

    if (ip->protocol != expected_proto)
        return -1;

    // ignore fragmented packet
    __u16 frag = bpf_ntohs(ip->frag_off);
    if (frag & 0x3FFF) // MF=1 or offset>0
        return -1;

    *off = cur_off + ip_hlen;
    return 0;
}

static __noinline int parse_ipv6_l4(struct __sk_buff* skb, __u32* off, __u8 expected_proto)
{
    __u32 cur_off = *off;
    if (cur_off > MAX_HDR_OFF)
        return -1;

    if (ensure_linear(skb, cur_off + sizeof(struct ipv6hdr)) < 0)
        return -1;

    void* data = (void*)(long)skb->data;
    void* data_end = (void*)(long)skb->data_end;
    __u8* cursor = (__u8*)data;

    struct ipv6hdr* ip6 = (struct ipv6hdr*)(cursor + cur_off);
    if ((void*)(ip6 + 1) > data_end)
        return -1;

    if (ip6->version != 6)
        return -1;

    __u8 nexthdr = ip6->nexthdr;
    cur_off += sizeof(*ip6);

    if (nexthdr == expected_proto) {
        *off = cur_off;
        return 0;
    }

    for (int i = 0; i < MAX_IPV6_EXT_HDRS; i++) {
        if (cur_off > MAX_HDR_OFF)
            return -1;

        if (nexthdr == IPPROTO_HOPOPTS || nexthdr == IPPROTO_ROUTING || nexthdr == IPPROTO_DSTOPTS) {
            struct ipv6_ext_hdr ext;
            if (bpf_skb_load_bytes(skb, cur_off, &ext, sizeof(ext)) < 0)
                return -1;

            __u32 ext_len = ((__u32)ext.hdrlen + 1) * 8;
            if (ext_len > 256 || cur_off + ext_len > MAX_HDR_OFF || cur_off + ext_len > skb->len)
                return -1;

            cur_off += ext_len;
            nexthdr = ext.nexthdr;
        } else if (nexthdr == IPPROTO_FRAGMENT) {
            struct ipv6_frag_hdr fh;
            if (bpf_skb_load_bytes(skb, cur_off, &fh, sizeof(fh)) < 0)
                return -1;

            // Ignore fragmented packet (offset > 0 or M flag == 1)
            if (bpf_ntohs(fh.frag_off) & 0xFFF9)
                return -1;

            if (cur_off + sizeof(fh) > MAX_HDR_OFF || cur_off + sizeof(fh) > skb->len)
                return -1;

            cur_off += sizeof(fh);
            nexthdr = fh.nexthdr;
        } else {
            // Skip AH, ESP, NONE, ICMPv6, or unknown headers
            return -1;
        }

        if (nexthdr == expected_proto) {
            *off = cur_off;
            return 0;
        }
    }

    return -1;
}

static __always_inline int parse_l3_l4(struct __sk_buff* skb, __u16 proto, __u32* off, __u8 expected_proto)
{
    if (proto == ETH_P_IP)
        return parse_ipv4_l4(skb, off, expected_proto);
    if (proto == ETH_P_IPV6)
        return parse_ipv6_l4(skb, off, expected_proto);
    return -1;
}

static __always_inline int parse_tcp_hdr(struct __sk_buff* skb, __u32 off,
    struct tcphdr** tcp_out,
    int* opt_off_out, int* opt_len_out)
{
    if (off > MAX_HDR_OFF)
        return -1;

    if (ensure_linear(skb, off + sizeof(struct tcphdr)) < 0)
        return -1;

    void* data = (void*)(long)skb->data;
    void* data_end = (void*)(long)skb->data_end;
    __u8* cursor = (__u8*)data;

    struct tcphdr* tcp = (struct tcphdr*)(cursor + off);
    if ((void*)(tcp + 1) > data_end)
        return -1;

    int tcp_hlen = tcp->doff * 4;
    if (tcp_hlen < (int)sizeof(*tcp) || tcp_hlen > (int)sizeof(*tcp) + MAX_TCP_OPT_LEN)
        return -1;

    if (off + (__u32)tcp_hlen > skb->len)
        return -1;

    *tcp_out = tcp;
    *opt_off_out = (int)off + (int)sizeof(*tcp);
    *opt_len_out = tcp_hlen - (int)sizeof(*tcp);
    return 0;
}

static __always_inline int is_first_syn(const struct tcphdr* tcp)
{
    // SYN=1, ACK=0
    return tcp->syn && !tcp->ack;
}

struct ts_opt_ctx {
    struct __sk_buff* skb;
    __u32 opt_off;
    __u32 opt_len;
    __u32 csum_off;
    __u32 i;
};

static long ts_opt_loop_cb(__u32 index, void* data)
{
    struct ts_opt_ctx* ctx = data;
    __u32 i = ctx->i;
    __u32 opt_len = ctx->opt_len;

    if (i >= opt_len || i >= MAX_TCP_OPT_LEN)
        return 1;

    __u8 kind = 0;
    if (bpf_skb_load_bytes(ctx->skb, ctx->opt_off + i, &kind, 1) < 0)
        return 1;

    if (kind == 0) // EOL
        return 1;

    if (kind == 1) { // NOP
        ctx->i = i + 1;
        return 0;
    }

    if (i + 1 >= opt_len)
        return 1;

    __u8 len = 0;
    if (bpf_skb_load_bytes(ctx->skb, ctx->opt_off + i + 1, &len, 1) < 0)
        return 1;

    if (len < 2 || i + (__u32)len > opt_len)
        return 1;

    // Timestamp: kind=8, len=10, TSval(4)+TSecr(4)
    // Replace entire 10-byte option with NOPs (0x01) to fully remove it.
    // Because opt_off is at TCP header offset 20 (even), an odd option
    // offset i causes each loaded 16-bit chunk to span [odd, even] TCP
    // bytes; byte-swapping aligns each word with the RFC 1071 16-bit
    // checksum boundaries (while 0x0101 is invariant under bswap16).
    if (kind == 8 && len == 10) {
        __be16 old_words[5];
        __u8 nops[10];

        if (bpf_skb_load_bytes(ctx->skb, ctx->opt_off + i, old_words, sizeof(old_words)) < 0)
            return 1;

        __builtin_memset(nops, 1, sizeof(nops));
        if (bpf_skb_store_bytes(ctx->skb, ctx->opt_off + i, nops, sizeof(nops), 0) < 0)
            return 1;

        __be16 new_word = bpf_htons(0x0101);
        int is_odd = i & 1;

        #pragma unroll
        for (int w = 0; w < 5; w++) {
            __be16 old_word = is_odd ? __builtin_bswap16(old_words[w]) : old_words[w];
            (void)bpf_l4_csum_replace(ctx->skb, ctx->csum_off, old_word, new_word,
                sizeof(new_word));
        }
        return 1;
    }

    ctx->i = i + len;
    return 0;
}

static __always_inline int clear_tcp_ts_option(struct __sk_buff* skb, __u32 opt_off, __u32 opt_len, __u32 csum_off)
{
    // Linux bpf_l4_csum_replace requires an even checksum offset (returns -EFAULT if odd).
    if ((csum_off & 1) != 0)
        return 0;

    if (opt_off > MAX_LINEAR_PULL || csum_off > MAX_LINEAR_PULL)
        return 0;

    if (opt_len < 10 || opt_len > MAX_TCP_OPT_LEN)
        return 0;

    struct ts_opt_ctx ctx = {
        .skb = skb,
        .opt_off = opt_off,
        .opt_len = opt_len,
        .csum_off = csum_off,
        .i = 0,
    };

    (void)bpf_loop(MAX_TCP_OPT_LEN, ts_opt_loop_cb, &ctx, 0);
    return 0;
}

SEC("tc/egress")
int clear_tcp_syn_ts(struct __sk_buff* skb)
{
    __u32 off = 0;
    __u16 proto = 0;

    if (parse_l2(skb, &off, &proto) < 0)
        return TCX_NEXT;

    if (parse_l3_l4(skb, proto, &off, IPPROTO_TCP) < 0)
        return TCX_NEXT;

    struct tcphdr* tcp = NULL;
    int opt_off = 0, opt_len = 0;

    if (parse_tcp_hdr(skb, off, &tcp, &opt_off, &opt_len) < 0)
        return TCX_NEXT;

    if (!is_first_syn(tcp))
        return TCX_NEXT;

    (void)clear_tcp_ts_option(skb, (__u32)opt_off, (__u32)opt_len, off + offsetof(struct tcphdr, check));

    return TCX_NEXT;
}

SEC("tc/egress")
int set_tcp_syn_window(struct __sk_buff* skb)
{
    __u32 off = 0;
    __u16 proto = 0;

    if (parse_l2(skb, &off, &proto) < 0)
        return TCX_NEXT;

    if (parse_l3_l4(skb, proto, &off, IPPROTO_TCP) < 0)
        return TCX_NEXT;

    struct tcphdr* tcp = NULL;
    int opt_off = 0, opt_len = 0;

    if (parse_tcp_hdr(skb, off, &tcp, &opt_off, &opt_len) < 0)
        return TCX_NEXT;

    if (!is_first_syn(tcp))
        return TCX_NEXT;

    __be16 old_window = tcp->window;
    __be16 new_window = bpf_htons(65535);

    if (old_window == new_window)
        return TCX_NEXT;

    __u32 csum_off = off + offsetof(struct tcphdr, check);
    if ((csum_off & 1) != 0)
        return TCX_NEXT;

    if (bpf_l4_csum_replace(skb, csum_off, old_window, new_window, sizeof(new_window)) == 0) {
        (void)bpf_skb_store_bytes(skb, off + offsetof(struct tcphdr, window),
            &new_window, sizeof(new_window), 0);
    }

    return TCX_NEXT;
}

SEC("tc/egress")
int set_ip_id_zero(struct __sk_buff* skb)
{
    __u32 off = 0;
    __u16 proto = 0;

    if (parse_l2(skb, &off, &proto) < 0)
        return TCX_NEXT;

    // IPv6 base header has no IP ID field; continue TCX chain.
    if (proto != ETH_P_IP)
        return TCX_NEXT;

    if (off > MAX_HDR_OFF)
        return TCX_NEXT;

    if (ensure_linear(skb, off + sizeof(struct iphdr)) < 0)
        return TCX_NEXT;

    void* data = (void*)(long)skb->data;
    void* data_end = (void*)(long)skb->data_end;
    __u8* cursor = (__u8*)data;

    struct iphdr* ip = (struct iphdr*)(cursor + off);
    if ((void*)(ip + 1) > data_end)
        return TCX_NEXT;

    if (ip->version != 4)
        return TCX_NEXT;

    __u32 ip_hlen = (__u32)ip->ihl * 4;
    if (ip_hlen < sizeof(*ip) || ip_hlen > 60)
        return TCX_NEXT;

    if (off + ip_hlen > skb->len)
        return TCX_NEXT;

    // Do not zero IP ID on fragmented IPv4 packets (breaks fragment reassembly).
    if (bpf_ntohs(ip->frag_off) & 0x3FFF)
        return TCX_NEXT;

    if (ip->id == 0)
        return TCX_NEXT;

    __u16 old_id = ip->id;
    __u16 new_id = 0;

    __u32 csum_off = off + offsetof(struct iphdr, check);
    if ((csum_off & 1) != 0)
        return TCX_NEXT;

    // Update IP checksum to account for the id field change, then zero the id
    if (bpf_l3_csum_replace(skb, csum_off, old_id, new_id, 2) == 0) {
        (void)bpf_skb_store_bytes(skb, off + offsetof(struct iphdr, id),
            &new_id, sizeof(new_id), BPF_F_RECOMPUTE_CSUM);
    }

    return TCX_NEXT;
}

SEC("tc/egress")
int set_ip_ttl(struct __sk_buff* skb)
{
    __u32 off = 0;
    __u16 proto = 0;

    if (parse_l2(skb, &off, &proto) < 0)
        return TCX_NEXT;

    if (off > MAX_HDR_OFF)
        return TCX_NEXT;

    if (proto == ETH_P_IP) {
        if (ensure_linear(skb, off + sizeof(struct iphdr)) < 0)
            return TCX_NEXT;

        void* data = (void*)(long)skb->data;
        void* data_end = (void*)(long)skb->data_end;
        __u8* cursor = (__u8*)data;

        struct iphdr* ip = (struct iphdr*)(cursor + off);
        if ((void*)(ip + 1) > data_end)
            return TCX_NEXT;

        if (ip->version != 4)
            return TCX_NEXT;

        __u32 ip_hlen = (__u32)ip->ihl * 4;
        if (ip_hlen < sizeof(*ip) || ip_hlen > 60)
            return TCX_NEXT;

        if (off + ip_hlen > skb->len)
            return TCX_NEXT;

        if (ip->ttl == target_ttl)
            return TCX_NEXT;

        // prevent modify desync inject packet
        if (ip->ttl < IP_TTL_MIN)
            return TCX_NEXT;

        __u8 new_ttl = target_ttl;
        __u16 old_ttl = bpf_htons((__u16)ip->ttl << 8);
        __u16 new_ttl_word = bpf_htons((__u16)new_ttl << 8);

        __u32 csum_off = off + offsetof(struct iphdr, check);
        if ((csum_off & 1) != 0)
            return TCX_NEXT;

        if (bpf_l3_csum_replace(skb, csum_off, old_ttl, new_ttl_word, sizeof(new_ttl_word)) == 0) {
            (void)bpf_skb_store_bytes(skb, off + offsetof(struct iphdr, ttl),
                &new_ttl, sizeof(new_ttl), BPF_F_RECOMPUTE_CSUM);
        }

        return TCX_NEXT;
    }

    if (proto == ETH_P_IPV6) {
        if (ensure_linear(skb, off + sizeof(struct ipv6hdr)) < 0)
            return TCX_NEXT;

        void* data = (void*)(long)skb->data;
        void* data_end = (void*)(long)skb->data_end;
        __u8* cursor = (__u8*)data;

        struct ipv6hdr* ip6 = (struct ipv6hdr*)(cursor + off);
        if ((void*)(ip6 + 1) > data_end)
            return TCX_NEXT;

        if (ip6->version != 6)
            return TCX_NEXT;

        // Protect NDP (hop_limit=255 / ICMPv6), link-local (fe80::/10),
        // multicast (ff00::/8), and desync inject packets (< IP_TTL_MIN).
        if (ip6->hop_limit == target_ttl || ip6->hop_limit < IP_TTL_MIN || ip6->hop_limit == 255)
            return TCX_NEXT;

        if (ip6->nexthdr == IPPROTO_ICMPV6)
            return TCX_NEXT;

        if (ip6->daddr.in6_u.u6_addr8[0] == 0xff)
            return TCX_NEXT;

        if (ip6->daddr.in6_u.u6_addr8[0] == 0xfe && (ip6->daddr.in6_u.u6_addr8[1] & 0xc0) == 0x80)
            return TCX_NEXT;

        if (ip6->saddr.in6_u.u6_addr8[0] == 0xfe && (ip6->saddr.in6_u.u6_addr8[1] & 0xc0) == 0x80)
            return TCX_NEXT;

        __u8 new_hl = target_ttl;
        (void)bpf_skb_store_bytes(skb, off + offsetof(struct ipv6hdr, hop_limit),
            &new_hl, sizeof(new_hl), BPF_F_RECOMPUTE_CSUM);

        return TCX_NEXT;
    }

    return TCX_NEXT;
}

SEC("tc/egress")
int block_quic(struct __sk_buff* skb)
{
    __u32 off = 0;
    __u16 proto = 0;

    if (parse_l2(skb, &off, &proto) < 0)
        return TCX_NEXT;

    if (parse_l3_l4(skb, proto, &off, IPPROTO_UDP) < 0)
        return TCX_NEXT;

    if (off > MAX_HDR_OFF)
        return TCX_NEXT;

    if (ensure_linear(skb, off + sizeof(struct udphdr)) < 0)
        return TCX_NEXT;

    void* data = (void*)(long)skb->data;
    void* data_end = (void*)(long)skb->data_end;
    __u8* cursor = (__u8*)data;

    struct udphdr* udp = (struct udphdr*)(cursor + off);
    if ((void*)(udp + 1) > data_end)
        return TCX_NEXT;

    __u16 dport = bpf_ntohs(udp->dest);
    if (dport == 443) {
        return TCX_DROP;
    }

    return TCX_NEXT;
}

char LICENSE[] SEC("license") = "GPL";
