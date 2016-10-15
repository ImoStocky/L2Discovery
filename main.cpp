/**
 * \file main.cpp
 * \author Imrich Štoffa
 * \brief L2 cdp and lldp packet monitorig program with basis support
 * for these protocols
 * \note Based on sniff.c example form Petr Matousek
 */
#include <stdio.h>
#include <stdlib.h>
#include <pcap.h>
#include <sys/utsname.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ether.h>
#include <arpa/inet.h>
#include <netinet/if_ether.h> 
#include <err.h>
#include <time.h>
#include <signal.h>
#include <unistd.h>

#include <getopt.h>
#include <cstdlib>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include "cdpPacket.h"
#include "lldpPacket.h"

#ifndef PCAP_ERRBUF_SIZE
#define PCAP_ERRBUF_SIZE 256
#endif

#define SIZE_ETHERNET 14       // offset of Ethernet header to L3 protocol
#define SIZE_LLC 8

#define ETHERTYPE_LLDP 0x88cc

#define LIBNET_CKSUM_CARRY(x) \
		(x = (x >> 16) + (x & 0xffff), (~(x + (x >> 16)) & 0xffff))



//Text colours
#define KNRM  "\x1B[0m"
#define KRED  "\x1B[1;31m"
#define KGRN  "\x1B[1;32m"
#define KYEL  "\x1B[1;33m"
#define KBLU  "\x1B[1;34m"
#define KMAG  "\x1B[1;35m"
#define KCYN  "\x1B[1;36m"
#define KWHT  "\x1B[1;37m"

int interrupt = 0;

void term_signal_handler(int sig)
{
	if (sig == SIGINT){
		fprintf(stderr, "Received interupt signal aborting capture\n");
		interrupt = 1;
	}
	return;
}

struct l2dp_config {
	char* platform;
	char* sw_version;
	int ttl;
	int duplex;
	char* dev_id;
	char* port_id;
	uint32_t capabilities;
	uint32_t address;
	int transmit;
};


char* packet_buffer[1500];

int
libnet_in_cksum(uint16_t *addr, int len)
{
	int sum;
#ifdef DEBIAN
	uint16_t last_byte;

    sum = 0;
    last_byte = 0;
#else
	union
	{
		uint16_t s;
		uint8_t b[2];
	}pad;

	sum = 0;
#endif

	while (len > 1)
	{
		sum += *addr++;
		len -= 2;
	}
#ifdef DEBIAN
	if (len == 1)
    {
        *(uint8_t *)&last_byte = *(uint8_t *)addr;
        sum += last_byte;
#else
	if (len == 1)
	{
		pad.b[0] = *(uint8_t *)addr;
		pad.b[1] = 0;
		sum += pad.s;
#endif
	}

	LIBNET_CKSUM_CARRY(sum);
	return sum;
}

uint16_t rfc_crc16(const char* addr, unsigned count)
{
	/* Compute Internet Checksum for "count" bytes
	 *         beginning at location "addr".
	 */
	register long sum = 0;

	while( count > 1 )  {
		/*  This is the inner loop */
		sum += * (unsigned short *) addr++;
		count -= 2;
	}

	/*  Add left-over byte, if any */
	if( count > 0 )
		sum += * (unsigned char *) addr;

	/*  Fold 32-bit sum to 16 bits */
	while (sum>>16)
		sum = (sum & 0xffff) + (sum >> 16);

	return ~sum;
}

void print_raw(char* base, int len)
{
	printf("0x");
	while(len--){
		printf("%02hhx ",*(base+len));
	}
}

void proc_packets(u_char *args, const struct pcap_pkthdr *header, const u_char *packet)
{
	static int n = 0;
	struct ip *my_ip;
	u_int size_ip;
	struct ether_header *eptr;

	n++;
	// print the packet header data
	printf(KCYN "Packet no. %d:\n" KNRM, n);
	printf("\tLength %d, received at %s", header->len, ctime((const time_t *) &header->ts.tv_sec));
	//    printf("Ethernet address length is %d\n",ETHER_HDR_LEN);

	eptr = (struct ether_header *) packet;
	printf("\tSource MAC: %s\n", ether_ntoa((const struct ether_addr *) &eptr->ether_shost));
	printf("\tDestination MAC: %s\n", ether_ntoa((const struct ether_addr *) &eptr->ether_dhost));

	if (ntohs(eptr->ether_type) == ETHERTYPE_IP) {        // IP packet
		printf("\tEthernet type is  0x%x, i.e. IP packet \n", ntohs(eptr->ether_type));
		// skip Ethernet header
		my_ip = (struct ip *) (packet + SIZE_ETHERNET);
		printf("\tIP: id 0x%x, hlen %d bytes, version %d, total length %d bytes, TTL %d\n", ntohs(my_ip->ip_id),
			   my_ip->ip_hl * 4, my_ip->ip_v, ntohs(my_ip->ip_len), my_ip->ip_ttl);
		printf("\tIP src = %s, ", inet_ntoa(my_ip->ip_src));
		printf("IP dst = %s", inet_ntoa(my_ip->ip_dst));

		char* buf[16];

		switch (my_ip->ip_p) {
		case 2: // IGMP protocol
			printf(", protocol IGMP (%d)\n", my_ip->ip_p);
			break;
		case 6: // TCP protocol
			printf(", protocol TCP (%d)\n", my_ip->ip_p);
			break;
		case 17: // UDP protocol
			printf(", protocol UDP (%d)\n", my_ip->ip_p);
			break;
		default: printf(", protocol %d\n", my_ip->ip_p);
		}
	} else if (ntohs(eptr->ether_type) == ETHERTYPE_ARP) // ARP packet
		printf("\tEthernet type is 0x%x, i.e., ARP packet\n", ntohs(eptr->ether_type));
	 else if (ntohs(eptr->ether_type) == ETHERTYPE_LLDP) { // ARP packet
		printf("\tEthernet type is 0x%x, i.e., LLDP packet\n", ntohs(eptr->ether_type));
		LLDP::printPacket((char*)(packet));
	} else {
		printf("\tLogical-link control data: ");
		print_raw(((char*)packet) + SIZE_LLC, SIZE_LLC);
		printf("\n");
		CDP::printPacket((char*)(packet));
	}

}

int main(int argc, char *argv[])
{
	char errbuf[PCAP_ERRBUF_SIZE];  // constant defined in pcap.h

	struct pcap_pkthdr header;
	const u_char *packet;
	struct utsname machine_uname;

	pcap_t *handle;
	char *dev = NULL;                      // input device
	struct in_addr a, b;
	bpf_u_int32 netaddr;            // network address configured at the input device
	bpf_u_int32 mask;               // network mask of the input device

	char* pcap_file = NULL;
	struct sigaction action;

	sigemptyset(&action.sa_mask);
	action.sa_flags = 0;
	action.sa_handler = term_signal_handler;
	//sigaction(SIGINT, &action, NULL);

	uname(&machine_uname);
	struct l2dp_config conf = {
		/*.platform =*/ (char *) &machine_uname.sysname,
		/*.sw_version =*/ (char *) &machine_uname.version,
		/*.ttl =*/ 180,
		/*.duplex =*/ 0,
		/*.dev_id =*/ (char *) &machine_uname.nodename,
		/*.port_id =*/ 0,
		/*.capabilities =*/ 0,
		/*.address =*/ 0,
		/*.transmit =*/ 0,
	};

	int c;
	int digit_optind = 0;

	static struct option long_options[] = {
		{"help", no_argument, 0, 'h'},
		{"file", required_argument, 0, 'f'},
		{"interface", required_argument, 0, 'i'},
		{"duplex", required_argument, 0, 0},
		{"platform", required_argument, 0, 0},
		{"send-hello", no_argument, 0, 0},
		{"ttl", required_argument, 0, 0},
		{"port-id", required_argument, 0, 0},
		{"device-id", required_argument, 0, 0},
		{"software-version", required_argument, 0, 0},
		{"capabilities", required_argument, 0, 0},
		{"address", required_argument, 0, 0},
		{0,0,0,0}
	};

	while(1) {
		int this_option_optind = optind ? optind : 1;
		int option_index = 0;

		c = getopt_long(argc, argv, "hi:f:", long_options, &option_index);
		if (c == -1) break;

		switch (c) {
		case 0:
			printf("option %s", long_options[option_index].name);
			if (optarg)
				printf(" with arg %s", optarg);
			printf("\n");
			switch (option_index) {
			case 2:
				conf.duplex = !strcmp("full", optarg); break;
			case 3:
				conf.platform = optarg; break;
			case 4:
				conf.transmit = 1; break;
			case 5:
				conf.ttl = strtol(optarg, NULL, 0); break;
			case 6:
				conf.port_id = optarg; break;
			case 7:
				conf.dev_id = optarg; break;
			case 8: conf.sw_version = optarg; break;

			//case 9: conf = optarg; break;
			case 10: //TODO:check
				inet_pton(AF_INET, optarg, &conf.address); break;
			}
			break;

		case 'h':
			printf("%s usage:\n-i <rozhraní>\n"
					   "-f|--file <pcap-soubor>\n"
					   "{--send-hello\n"
					   "\t{--ttl <sekundy>}\n\t{--duplex [full|half]}\n\t{--software-version <verze>}\n"
					   "\t{--device-id <identifikátor>}\n\t{--platform <platforma>}\n\t{--port-id <rozhraní>}\n"
					   "\t{--capabilities <integer>}\n\t{--address <IPv4>}\n}",argv[0]);
			break;
		case 'i':
			printf("Interface required: %s\n", optarg);
			dev = optarg;
			break;
		case 'f':
			printf("Reading file: %s\n", optarg);
			pcap_file = optarg;
		case '?':
			break;

		default:
			printf("?? getopt returned character code 0%o ??\n", c);
		}
	}

	if (optind < argc) {
		printf("non-option ARGV-elements: ");
		while (optind < argc)
			printf("%s ", argv[optind++]);
		printf("\n");
	}

	// open the interface for live sniffing
	if (!pcap_file){
		if (!dev) {
			// open the device to sniff data
			if ((dev = pcap_lookupdev(errbuf)) == NULL)
				err(1, "Can't open input device");
		}

		// get IP address and mask of the sniffing interface
		if (pcap_lookupnet(dev, &netaddr, &mask, errbuf) == -1)
			err(1, "pcap_lookupnet() failed");

		a.s_addr = netaddr;
		if (!conf.address) {
			conf.address = netaddr;
		}
		if (!conf.port_id) {
			conf.port_id = dev;
		}
		printf("Opening interface \"%s\" with net address %s,", dev, inet_ntoa(a));
		b.s_addr = mask;
		printf("mask %s for listening...\n", inet_ntoa(b));

		if ((handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf)) == NULL)
			err(1, "pcap_open_live() failed\n");

		struct cdp_packet* pack = (struct cdp_packet*)(&packet_buffer);

		pcap_inject(handle, (const void*)packet_buffer, SIZE_ETHERNET + SIZE_LLC);

	} else {
		if ((handle = pcap_open_offline(pcap_file, errbuf)) == NULL)
			err(1,"Can't open file %s for reading",pcap_file);
	}
	struct bpf_program fp;          // the compiled filter
	// compile the filter // remove arp after cdp implementation
	if (pcap_compile(handle,&fp,"( ether[12:2] <= 1500 && ether[14:2] == 0xAAAA && ether[16:1] == 0x03 &&"
		"ether[17:2] == 0x0000 && ether[19:1] == 0x0C && ether[20:2] == 0x2000 ) or ether proto 0x88cc",0 ,netaddr) == -1)
		err(1,"pcap_compile() failed");

	// set the filter to the packet capture handle
	if (pcap_setfilter(handle,&fp) == -1)
		err(1,"pcap_setfilter() failed");

	// read packets from the file/interface
	if (pcap_loop(handle,-1, proc_packets,NULL) == -1)
		err(1,"pcap_loop() failed");

	// close the capture device and deallocate resources
	pcap_close(handle);
	return 0;
}

