/*
 * Copyright (c) 1999 - 2005 NetGroup, Politecnico di Torino (Italy)
 * Copyright (c) 2005 - 2006 CACE Technologies, Davis (California)
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 * notice, this list of conditions and the following disclaimer in the
 * documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the Politecnico di Torino, CACE Technologies
 * nor the names of its contributors may be used to endorse or promote
 * products derived from this software without specific prior written
 * permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 */

#ifdef _MSC_VER
/*
 * we do not want the warnings about the old deprecated and unsecure CRT functions
 * since these examples can be compiled under *nix as well
 */
#define _CRT_SECURE_NO_WARNINGS
#endif

#include <stdio.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <iphlpapi.h>
#include "pcap.h"
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "wpcap.lib")

#define OPTPARSE_IMPLEMENTATION
#define OPTPARSE_API static
#include "getopt.h"

/* windows: 100Mbps: 120U, 10Mbps: 1220U  */
#define TX_INTERVAL_US_IN_10M   (1220U)
#define TX_INTERVAL_US_IN_100M  (120U)
#define TX_INTERVAL_US_IN_1000M (0U)
#elif defined(__linux__)
#include <pcap.h>
#include <time.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <unistd.h>

#define OPTPARSE_IMPLEMENTATION
#define OPTPARSE_API static
#include <getopt.h>

/* linux: 100Mbps: 65U, 10Mbps: 1170U  */
#define TX_INTERVAL_US_IN_10M   (1170U)
#define TX_INTERVAL_US_IN_100M  (65U)
#define TX_INTERVAL_US_IN_1000M (0U)
#else
#error "Platform not supported."
#endif

#define TX_BUFFER_SIZE   (2048U)
#define MAC_ADDR_LEN     (6U)
#define ETH_HDR_LEN      (14U)
#define ETH_PREAMBLE_LEN (7U)
#define ETH_SFD_LEN      (1U)
#define ETH_FCS_LEN      (4U)
#define ETH_IFG_LEN      (12U)

static uint8_t sg_tx_buffer[TX_BUFFER_SIZE];
static uint8_t sg_mac_addr_broadcast[MAC_ADDR_LEN] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

static int utils_hex_char_to_nibble(char c)
{
    int ret;

    if (c >= '0' && c <= '9') {
        ret = c - '0';
    } else if (c >= 'A' && c <= 'F') {
        ret = c - 'A' + 10;
    } else if (c >= 'a' && c <= 'f') {
        ret = c - 'a' + 10;
    } else {
        ret = -1;
    }

    return ret;
}

static int utils_mac_str_to_bytes(const char *mac_str, uint8_t *mac_bytes)
{
    char        delim = '\0';
    const char *p     = mac_str;
    uint8_t     i;
    int         high, low;

    if (!mac_str || !mac_bytes) {
        return -1;
    }

    for (i = 0U; i < 6U; i++) {
        /* Parse high nibble. */
        high = utils_hex_char_to_nibble(*p++);
        if (high < 0) {
            return -1;
        }

        /* Parse low nibble. */
        low = utils_hex_char_to_nibble(*p++);
        if (low < 0) {
            return -1;
        }

        mac_bytes[i] = ((uint8_t)high << 4) | (uint8_t)low;

        /* After each byte except the last, expect a consistent delimiter. */
        if (i < 5U) {
            if (*p != ':' && *p != '-') {
                /* Missing or invalid delimiter. */
                return -1;
            }

            if (delim == '\0') {
                /* Remember the first delimiter. */
                delim = *p;
            } else if (*p != delim) {
                /* Inconsistent delimiter (e.g., mixed ':' and '-'). */
                return -1;
            }

            /* Skip the delimiter. */
            p++;
        }
    }

    /* Ensure the string ends exactly after 6 bytes. */
    if (*p != '\0') {
        return -1;
    }

    return 0;
}

static int utils_get_mac_by_pcap_if(pcap_if_t *pcap_if, uint8_t *mac_bytes)
{
    if (!pcap_if || !mac_bytes) {
        return -1;
    }

#ifdef _WIN32
    DWORD                 ret;
    ULONG                 iterations   = 0U;
    ULONG                 buf_len      = 15000U;
    PIP_ADAPTER_ADDRESSES all_adapter  = NULL;
    PIP_ADAPTER_ADDRESSES curr_adapter = NULL;
    bool                  found        = false;

    do {
        all_adapter = (IP_ADAPTER_ADDRESSES *)malloc(buf_len);
        if (NULL == all_adapter) {
            return -1;
        }

        ret = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, NULL, all_adapter, &buf_len);
        if (ERROR_BUFFER_OVERFLOW == ret) {
            free(all_adapter);
            all_adapter = NULL;
        } else {
            break;
        }

        iterations++;
    } while ((ERROR_BUFFER_OVERFLOW == ret) && (iterations < 3U));

    if (NO_ERROR != ret) {
        free(all_adapter);
        return -1;
    }

    curr_adapter = all_adapter;
    while (curr_adapter) {
        char adapter_description_str[768];
        int  adapter_description_len = WideCharToMultiByte(CP_UTF8, 0, curr_adapter->Description, -1, &adapter_description_str[0], sizeof(adapter_description_str), NULL, NULL);
        if (0 == adapter_description_len) {
            continue;
        }

        if (0 == strcmp((const char *)(pcap_if->description), (const char *)adapter_description_str)) {
            memcpy(mac_bytes, curr_adapter->PhysicalAddress, MAC_ADDR_LEN);
            found = true;
            break;
        }
        curr_adapter = curr_adapter->Next;
    }
    if (true == found) {
        ret = 0;
    } else {
        ret = -1;
    }

    free(all_adapter);
    return ret;
#elif defined(__linux__)
    int          ret, sockfd;
    struct ifreq ifr;

    sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) {
        return -1;
    }

    strncpy(ifr.ifr_name, pcap_if->name, IFNAMSIZ - 1);
    ifr.ifr_name[IFNAMSIZ - 1] = '\0';

    if (0 == ioctl(sockfd, SIOCGIFHWADDR, &ifr)) {
        memcpy(mac_bytes, ifr.ifr_hwaddr.sa_data, MAC_ADDR_LEN);
        ret = 0;
    } else {
        ret = -1;
    }

    close(sockfd);
    return ret;
#else
#error "Platform not supported."
#endif
}

static void utils_sleep_us(int us)
{
    if (0 == us) {
        return;
    }

#if defined(_WIN32)
    uint64_t      target;
    LARGE_INTEGER freq, start, current;

    /* Get high-resolution performance counter frequency (ticks per second). */
    QueryPerformanceFrequency(&freq);

    /* Record start time. */
    QueryPerformanceCounter(&start);

    /* Calculate target counter value: start + (us * freq) / 1,000,000. */
    target = start.QuadPart + (uint64_t)us * freq.QuadPart / 1000000ULL;

    /* Busy-wait until the target time is reached. */
    do {
        QueryPerformanceCounter(&current);
    } while (current.QuadPart < target);
#elif defined(__linux__)
    usleep(us);
#else
#error "Platform not supported."
#endif
}

static void eth_build_frame(uint8_t *dst_mac, uint8_t *src_mac, uint32_t length)
{
    uint32_t i;
    uint32_t data_len = length - ETH_HDR_LEN;

    /* DMAC */
    memcpy(&sg_tx_buffer[0], &dst_mac[0], MAC_ADDR_LEN);

    /* SMAC */
    memcpy(&sg_tx_buffer[MAC_ADDR_LEN], &src_mac[0], MAC_ADDR_LEN);

    sg_tx_buffer[12] = (data_len >> 8) & 0xFFU;
    sg_tx_buffer[13] = data_len & 0xFFU;

    for (i = ETH_HDR_LEN; i < length; i++) {
        sg_tx_buffer[i] = i % 0xFFU;
        // sg_tx_buffer[i] = 0x00U;
    }
}

static void eth_build_magic_packet(uint8_t *dst_mac)
{
    uint8_t i;

    /* DMAC */
    memcpy(&sg_tx_buffer[0], &sg_mac_addr_broadcast[0], MAC_ADDR_LEN); /* broadcast */

    for (i = 1U; i <= 16U; i++) {
        memcpy(&sg_tx_buffer[MAC_ADDR_LEN * i], &dst_mac[0], MAC_ADDR_LEN);
    }
}

int main(int argc, char *argv[])
{
    const char usage_msg[] =
        "Usage: %s options:\n"
        "    -n, --nic              Network interface card.\n"
        "    -m, --mac              Destination MAC address, argument: XX:XX:XX:XX:XX:XX.\n"
        "    -p, --pkt              Packet number to send, argument: 0 ~ 2147483647.\n"
        "    -s, --speed            Ethernet speed, argument: 10, 100, 1000.\n"
        "    -L, --length           Data length without 4 bytes FCS, argument: 60 ~ 1514.\n"
        "    -M, --magic            Send magic packet.\n"
        "    -l, --list-nic         List all network interface card.\n"
        "    -h, --help             Print usage\n"
        "\n";

    int                  option, option_index;
    static struct option long_options[] = {
        {"nic", required_argument, NULL, 'n'},
        {"mac", required_argument, NULL, 'm'},
        {"pkt", required_argument, NULL, 'p'},
        {"speed", required_argument, NULL, 's'},
        {"length", required_argument, NULL, 'L'},
        {"magic", no_argument, NULL, 'M'},
        {"list-nic", no_argument, NULL, 'l'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, 0, 0}};

    /* Argument. */
    int         arg_pkt     = 1;
    int         arg_speed   = 100;
    int         arg_length  = 1514U;
    const char *arg_nic     = NULL;
    const char *arg_mac     = NULL;
    /* No argument. */
    bool        is_magic    = false;
    bool        is_list_nic = false;
    bool        is_help     = false;

    uint8_t  dst_mac[MAC_ADDR_LEN];
    uint8_t  src_mac[MAC_ADDR_LEN];
    uint32_t interval_us;

    /* Device and Pcap info. */
    int        i;
    char       err_buf[PCAP_ERRBUF_SIZE];
    pcap_if_t *all_dev;
    pcap_if_t *curr_dev;
    pcap_t    *pcap_handle;

    /* Parse args */
    while ((option = getopt_long(argc, argv, "n:m:p:s:L:Mlh", long_options, &option_index)) != EOF) {
        switch (option) {
        case 'n':
            arg_nic = optarg;
            break;
        case 'm':
            arg_mac = optarg;
            break;
        case 'p':
            arg_pkt = atoi(optarg);
            break;
        case 's':
            arg_speed = atoi(optarg);
            break;
        case 'L':
            arg_length = atoi(optarg);
            break;
        case 'M':
            is_magic = true;
            break;
        case 'l':
            is_list_nic = true;
            break;
        case 'h':
            is_help = true;
            break;
        default:
            printf("Error in unknown option: -%c.\n", option);
            return -1;
        }
    }

    /* Print usage. */
    if (true == is_help) {
        printf(usage_msg, argv[0]);
        return 0;
    }

    if (-1 == pcap_findalldevs(&all_dev, err_buf)) {
        fprintf(stderr, "Error in pcap_findalldevs: %s\n.", err_buf);
        return -1;
    }

    /* List interfaces. */
    if (true == is_list_nic) {
        i = 0;
        for (curr_dev = all_dev; curr_dev; curr_dev = curr_dev->next) {
            printf("%d. %s", ++i, curr_dev->name);
            if (curr_dev->description) {
                printf(" (%s)\n", curr_dev->description);
            } else {
                printf(" (No description available)\n");
            }
        }
        if (0 == i) {
            printf("No interfaces found. Please check if pcap is installed.\n");
        }
        pcap_freealldevs(all_dev);
        return 0;
    }

    /* Parse the 'nic' parameter. */
    if (NULL != arg_nic) {
        i = 0;
        for (curr_dev = all_dev; curr_dev; curr_dev = curr_dev->next) {
#if defined(_WIN32)
            if (0 == strcmp(arg_nic, curr_dev->description)) {
#elif defined(__linux__)
            if (0 == strcmp(arg_nic, curr_dev->name)) {
#else
#error "Platform not supported."
#endif
                i++;
                break;
            }
        }
        if (0 == i) {
            printf("Invalid parameter: the 'nic' parameter was not found in the interface list.\n");
            pcap_freealldevs(all_dev);
            return -1;
        }
    } else {
        printf("Invalid parameter: the 'nic' parameter was not provided.\n");
        pcap_freealldevs(all_dev);
        return -1;
    }

    /* Parse the 'mac' parameter. */
    if (NULL != arg_mac) {
        if (0 != utils_mac_str_to_bytes((const char *)arg_mac, dst_mac)) {
            printf("Invalid parameter: the 'mac' parameter has an incorrect format.\n");
            pcap_freealldevs(all_dev);
            return -1;
        }
    } else {
        printf("Invalid parameter: the 'mac' parameter was not provided.\n");
        pcap_freealldevs(all_dev);
        return -1;
    }

    /* Parse the 'pkt' parameter, the magic packet does not require this parameter. */
    if (0 >= arg_pkt && false == is_magic) {
        printf("Invalid parameter: the 'pkt' parameter must be greater than 0.\n");
        pcap_freealldevs(all_dev);
        return -1;
    }

    /* Parse the 'speed' parameter, the magic packet does not require this parameter. */
    if (10 == arg_speed) {
        interval_us = TX_INTERVAL_US_IN_10M;
    } else if (100 == arg_speed) {
        interval_us = TX_INTERVAL_US_IN_100M;
    } else if (1000 == arg_speed) {
        interval_us = TX_INTERVAL_US_IN_1000M;
    } else if (false == is_magic) {
        printf("Invalid parameter: the 'speed' parameter must be 10, 100, or 1000.\n");
        pcap_freealldevs(all_dev);
        return -1;
    }

    /* Parse the 'length' parameter, the magic packet does not require this parameter. */
    if (ETH_HDR_LEN >= arg_length && false == is_magic) {
        printf("Invalid parameter: the 'length' parameter must be greater than %d.\n", ETH_HDR_LEN);
        pcap_freealldevs(all_dev);
        return -1;
    }

    /* Open the interface. */
    pcap_handle = pcap_open_live(curr_dev->name, 65536, 1, 1000, err_buf);
    if (NULL == pcap_handle) {
        fprintf(stderr, "Unable to open the interface %s (%s) is not supported.\n", curr_dev->name, curr_dev->description ? curr_dev->description : "No description available");
        pcap_freealldevs(all_dev);
        return -1;
    }
    printf("Open the interface %s (%s).\n", curr_dev->name, curr_dev->description ? curr_dev->description : "No description available");

    /* Check the link layer. We support only ethernet for simplicity. */
    if (DLT_EN10MB != pcap_datalink(pcap_handle)) {
        fprintf(stderr, "This program works only on ethernet networks.\n");
        pcap_close(pcap_handle);
        pcap_freealldevs(all_dev);
        return -1;
    }

    /* Get local MAC address. */
    if (0 != utils_get_mac_by_pcap_if(curr_dev, src_mac)) {
        fprintf(stderr, "Get local MAC address failed.\n");
        pcap_close(pcap_handle);
        pcap_freealldevs(all_dev);
        return -1;
    }

    /* Send frame. */
    if (true == is_magic) {
        printf("Send magic packet ...\n");
        eth_build_magic_packet(dst_mac);

        if (0 != pcap_sendpacket(pcap_handle, sg_tx_buffer, 102)) {
            fprintf(stderr, "Send magic packet failed: %s.\n", pcap_geterr(pcap_handle));
        }
    } else {
        printf("Send %d packets ...\n", arg_pkt);
        eth_build_frame(dst_mac, src_mac, arg_length);

        /* Calc time. */
        double    send_time;
        long long send_bits;
        double    send_bps;
        double    send_pps;
#if defined(_WIN32)
        LARGE_INTEGER ts_start, ts_end, freq;
        QueryPerformanceFrequency(&freq);
        QueryPerformanceCounter(&ts_start);
#elif defined(__linux__)
        struct timespec ts_start, ts_end;
        clock_gettime(CLOCK_REALTIME, &ts_start);
#else
#error "Platform not supported."
#endif

        for (i = 0; i < arg_pkt; i++) {
            if (0 != pcap_sendpacket(pcap_handle, sg_tx_buffer, arg_length)) {
                fprintf(stderr, "Send the packet failed: %s\n.", pcap_geterr(pcap_handle));
            }
            utils_sleep_us(interval_us);
        }

#if defined(_WIN32)
        QueryPerformanceCounter(&ts_end);
        send_time = (ts_end.QuadPart - ts_start.QuadPart) / (double)freq.QuadPart;
#elif defined(__linux__)
        clock_gettime(CLOCK_REALTIME, &ts_end);
        send_time = (ts_end.tv_sec - ts_start.tv_sec) + (ts_end.tv_nsec - ts_start.tv_nsec) / (double)1000000000L;
#else
#error "Platform not supported."
#endif

        send_bits = arg_pkt * (arg_length + ETH_PREAMBLE_LEN + ETH_SFD_LEN + ETH_FCS_LEN + ETH_IFG_LEN) * 8LL;
        send_bps  = send_bits / send_time;
        send_pps  = arg_pkt / send_time;

        printf("Send time: %f seconds\n", send_time);
        printf("Send bits: %lld bits\n", send_bits);
        printf("Send bps:  %f bps\n", send_bps);
        printf("Send pps:  %f pps\n", send_pps);
    }

    /* Close the interface. */
#if defined(_WIN32)
    Sleep(1000);
#elif defined(__linux__)
    sleep(1);
#else
#error "Platform not supported."
#endif
    printf("Close the interface %s (%s).\n", curr_dev->name, curr_dev->description ? curr_dev->description : "No description available");

    /* Release device and handle */
    pcap_freealldevs(all_dev);
    pcap_close(pcap_handle);

    return 0;
}
