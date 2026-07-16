//  wal-mysqldb -- a high-assurance Ada/SPARK MySQL / MariaDB
//  one-way binlog mirror over a data diode.
//  Copyright (C) 2026  Alin-Adrian Anton <alin.anton@upt.ro>
//  SPDX-License-Identifier: AGPL-3.0-or-later

/*  wt_dpdk_shim.c -- non-inline C wrappers over DPDK's static-inline data path.
 *
 *  WHY THIS FILE MUST EXIST
 *  ------------------------
 *  DPDK's packet loop -- rte_eth_rx_burst(), rte_eth_tx_burst() and the whole
 *  rte_pktmbuf_* family -- is `static inline` in the headers, so it exports NO
 *  symbols (`nm` confirms: zero) and Ada's `Import, Convention => C` cannot
 *  reach it.  The *setup* calls are real symbols; the data path is not.  Hence
 *  this translation unit: it turns the inline API into real symbols Ada imports
 *  exactly as the daemons import the socket calls today.
 *
 *  ASSURANCE (docs/ASSURANCE.md)
 *  -----------------------------
 *  This file is inside the TCB and on the data path.  It is kept small and
 *  total so it can be reviewed line by line:
 *    - mbuf lifetime NEVER escapes this file.  RX copies whole packets out and
 *      frees every mbuf; TX allocates, fills, transmits and frees on failure.
 *      Ada therefore never holds a DPDK pointer.
 *    - RX is bounded: it writes at most max_pkts * WT_MAX_PKT bytes, and
 *      max_pkts is clamped to WT_BURST regardless of the caller.
 *    - Frames that are not ours (wrong EtherType, wrong length) are dropped
 *      here, so Ada receives only well-formed candidate packets.
 *
 *  WIRE FORMAT
 *  -----------
 *      | rte_ether_hdr (14) | packet (<= 1472 bytes, verbatim) |
 *  EtherType 0x88B9 (an IEEE "local experimental" value, distinct from the
 *  0x88B6 gnat-lt-pro, 0x88B7 opc-diode and 0x88B8 wal-postgresqldb use, so all
 *  four can share a lab segment).  The packet rides raw: no IP, no UDP.  WT_MAX_PKT = 1472 covers an
 *  archive Lt_Wire packet (1472) and a streaming Diode_Wire packet (<= 1425).
 */

#include <stdint.h>
#include <string.h>
#include <stdio.h>

#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_ether.h>

#define WT_MAX_PKT    1472                             /* Wt_Dpdk.Max_Frame     */
#define WT_ETHERTYPE  0x88B9
#define WT_BURST      64                               /* = Wt_Dpdk.Batch       */

static struct rte_mempool   *wt_pool;
static uint16_t              wt_port;
static int                   wt_ready;
static struct rte_ether_addr wt_src;
static struct rte_ether_addr wt_dst = {                /* default: broadcast    */
    .addr_bytes = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }
};

static int wt_port_init(uint16_t port)
{
    struct rte_eth_conf conf;
    uint16_t nrx = 1024, ntx = 1024;

    memset(&conf, 0, sizeof conf);
    if (rte_eth_dev_configure(port, 1, 1, &conf) != 0)             return -1;
    if (rte_eth_dev_adjust_nb_rx_tx_desc(port, &nrx, &ntx) != 0)   return -1;
    if (rte_eth_rx_queue_setup(port, 0, nrx,
            rte_eth_dev_socket_id(port), NULL, wt_pool) < 0)       return -1;
    if (rte_eth_tx_queue_setup(port, 0, ntx,
            rte_eth_dev_socket_id(port), NULL) < 0)                return -1;
    if (rte_eth_dev_start(port) < 0)                               return -1;

    rte_eth_promiscuous_enable(port);                  /* we filter, not the NIC */
    if (rte_eth_macaddr_get(port, &wt_src) != 0)                   return -1;
    return 0;
}

int wt_dpdk_wait_link(int timeout_ms)
{
    struct rte_eth_link link;
    int waited = 0;
    if (!wt_ready) return 0;
    while (waited < timeout_ms) {
        memset(&link, 0, sizeof link);
        if (rte_eth_link_get_nowait(wt_port, &link) == 0 &&
            link.link_status == RTE_ETH_LINK_UP)
            return 1;
        rte_delay_ms(50);
        waited += 50;
    }
    return 0;
}

int wt_dpdk_init(int argc, char **argv)
{
    uint16_t p;
    if (wt_ready) return 0;

    if (rte_eal_init(argc, argv) < 0) {
        fprintf(stderr, "[dpdk] rte_eal_init: %s\n", rte_strerror(rte_errno));
        return -1;
    }
    if (rte_eth_dev_count_avail() == 0) {
        fprintf(stderr, "[dpdk] no ethdev port available "
                        "(did you pass --vdev=... or bind a NIC?)\n");
        return -1;
    }
    wt_pool = rte_pktmbuf_pool_create("WT_MBUF", 8191, 256, 0,
                                      RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
    if (wt_pool == NULL) {
        fprintf(stderr, "[dpdk] mbuf pool: %s\n", rte_strerror(rte_errno));
        return -1;
    }
    wt_port = 0;
    RTE_ETH_FOREACH_DEV(p) { wt_port = p; break; }
    if (wt_port_init(wt_port) != 0) {
        fprintf(stderr, "[dpdk] port %u init failed\n", (unsigned) wt_port);
        return -1;
    }
    wt_ready = 1;
    return 0;
}

int wt_dpdk_set_dst(const char *mac)
{
    struct rte_ether_addr a;
    if (mac == NULL || rte_ether_unformat_addr(mac, &a) != 0)
        return -1;
    wt_dst = a;
    return 0;
}

/* Poll one burst.  Copies up to max_pkts packets into `out` (each in its own
   WT_MAX_PKT-byte slot), writing each packet's true length into out_lens. */
int wt_dpdk_rx_burst(unsigned char *out, int *out_lens, int max_pkts)
{
    struct rte_mbuf *m[WT_BURST];
    uint16_t n, i;
    int k = 0;

    if (!wt_ready || out == NULL || out_lens == NULL || max_pkts <= 0)
        return 0;
    if (max_pkts > WT_BURST)
        max_pkts = WT_BURST;

    n = rte_eth_rx_burst(wt_port, 0, m, (uint16_t) max_pkts);

    for (i = 0; i < n; i++) {
        const struct rte_ether_hdr *eh =
            rte_pktmbuf_mtod(m[i], const struct rte_ether_hdr *);
        uint16_t dlen = rte_pktmbuf_data_len(m[i]);

        if (dlen > RTE_ETHER_HDR_LEN &&
            (size_t)(dlen - RTE_ETHER_HDR_LEN) <= WT_MAX_PKT &&
            eh->ether_type == rte_cpu_to_be_16(WT_ETHERTYPE)) {
            int plen = (int) (dlen - RTE_ETHER_HDR_LEN);
            memcpy(out + (size_t) k * WT_MAX_PKT,
                   (const unsigned char *) eh + RTE_ETHER_HDR_LEN,
                   (size_t) plen);
            out_lens[k] = plen;
            k++;
        }
        rte_pktmbuf_free(m[i]);
    }
    return k;
}

/* Transmit one packet of `len` bytes.  1 = handed to the driver, 0 = dropped. */
int wt_dpdk_tx(const unsigned char *pkt, int len)
{
    struct rte_mbuf *m;
    struct rte_ether_hdr *eh;
    char *p;
    int frame;

    if (!wt_ready || pkt == NULL || len <= 0 || len > WT_MAX_PKT)
        return 0;
    frame = RTE_ETHER_HDR_LEN + len;

    m = rte_pktmbuf_alloc(wt_pool);
    if (m == NULL) return 0;

    p = rte_pktmbuf_append(m, frame);
    if (p == NULL) { rte_pktmbuf_free(m); return 0; }

    eh = (struct rte_ether_hdr *) p;
    rte_ether_addr_copy(&wt_dst, &eh->dst_addr);
    rte_ether_addr_copy(&wt_src, &eh->src_addr);
    eh->ether_type = rte_cpu_to_be_16(WT_ETHERTYPE);
    memcpy(p + RTE_ETHER_HDR_LEN, pkt, (size_t) len);

    if (rte_eth_tx_burst(wt_port, 0, &m, 1) == 0) {
        rte_pktmbuf_free(m);
        return 0;
    }
    return 1;
}

void wt_dpdk_fini(void)
{
    if (!wt_ready) return;
    rte_eth_dev_stop(wt_port);
    rte_eth_dev_close(wt_port);
    rte_eal_cleanup();
    wt_ready = 0;
}
