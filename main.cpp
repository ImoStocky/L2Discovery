/**
 * \file main.cpp
 * \author Imrich Štoffa
 * \brief L2 cdp and lldp packet monitorig program with basic support
 * for these protocols
 *
 * \note Based on sniff.c example form Petr Matousek
 */
#include <stdio.h>
#include <stdlib.h>
#include <pcap.h>
#include <sys/utsname.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ether.h>
#include <arpa/inet.h>
#include <netinet/if_ether.h> 
#include <err.h>
#include <unistd.h>

#include <getopt.h>
#include <cstdlib>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <ifaddrs.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>     //ifreq

#include <thread>

#include "cdpPacket.h"
#include "lldpPacket.h"

#ifndef PCAP_ERRBUF_SIZE
#define PCAP_ERRBUF_SIZE 256
#endif

#define SIZE_ETHERNET 14       // offset of Ethernet header to L3 protocol
#define SIZE_LLC 8

#define ETHERTYPE_LLDP 0x88cc

//Text colours
#define KNRM  "\x1B[0m"
#define KRED  "\x1B[1;31m"
#define KGRN  "\x1B[1;32m"
#define KYEL  "\x1B[1;33m"
#define KBLU  "\x1B[1;34m"
#define KMAG  "\x1B[1;35m"
#define KCYN  "\x1B[1;36m"
#define KWHT  "\x1B[1;37m"


//Procedure, to periodically send CDP message
void cdp_send_handler(class CDP *packet, pcap_t *handle, int start_interval, int interval)
{
	packet->send(handle);
	sleep(start_interval);
	packet->send(handle);
	sleep(start_interval);
	packet->send(handle);
	sleep(start_interval);

	while(1) {
		packet->send(handle);
		sleep(interval);
	}
}

//Structure that holds configuration for L2 protocols
struct l2dp_config {
	char* platform;
	char* sw_version;         // like uname -a
	int ttl;
	int duplex;               // program does not determine automatically
	char* dev_id;
	char* port_id;
	uint32_t capabilities;
	uint32_t address;
	int transmit;             // nonzero on send-hello
};

//Dump data in hexadecimal
void print_raw(char* base, int len)
{
	int x = 0;
	while(x < len){
		//Newline every 8th byte
		if ((x & 0x7) == 0x0 && x) {
			printf("\n");
		}
		printf("%02hhx ",*(base + x++));
	}
}

//Packet processing procedure
void proc_packets(u_char *args, const struct pcap_pkthdr *header, const u_char *packet)
{
	static int n = 0;
	struct ether_header *eptr;

	n++;
	// print the packet header data
	// Use colour to separeate packets
	printf(KCYN "Packet no. %d:\n" KNRM, n);
	printf("Length %d, received at %s", header->len, ctime((const time_t *) &header->ts.tv_sec));

	eptr = (struct ether_header *) packet;
	printf("Source MAC: %s\n", ether_ntoa((const struct ether_addr *) &eptr->ether_shost));
	printf("Destination MAC: %s\n", ether_ntoa((const struct ether_addr *) &eptr->ether_dhost));
	// assume only cdp and lldp packet are present
	if (ntohs(eptr->ether_type) == ETHERTYPE_LLDP) { // ARP packet
		printf("Ethernet type is 0x%x, i.e., LLDP packet\n", ntohs(eptr->ether_type));
		// use lldp printer
		LLDP::printPacket((char*)(packet));
	} else {
		printf("Logical-link control data:\n");
		print_raw(((char*)packet) + SIZE_LLC, SIZE_LLC);
		printf("\n");
		// use cdp printer
		CDP::printPacket((char*)(packet));
	}
}

int main(int argc, char *argv[])
{
	char errbuf[PCAP_ERRBUF_SIZE];  // constant defined in pcap.h

	struct utsname machine_uname;

	char *dev = NULL;               // input device
	struct in_addr a, b;
	bpf_u_int32 netaddr;            // network address configured at the input device
	bpf_u_int32 mask;               // network mask of the input device
	char srcmac[6];
	char* pcap_file = NULL;

	pcap_t *handle;
	class CDP cdpPacket;

	uname(&machine_uname);
	char unamea[sizeof(struct utsname)] = {0};
	snprintf(unamea, sizeof(struct utsname), "%s %s %s %s %s", machine_uname.sysname,
			 machine_uname.nodename, machine_uname.release, machine_uname.version, machine_uname.machine);


	struct l2dp_config conf = {
		/*.platform =*/ (char *) &machine_uname.sysname,
		/*.sw_version =*/ (&unamea[0]),
		/*.ttl =*/ 180,
		/*.duplex =*/ -2,
		/*.dev_id =*/ (char *) &machine_uname.nodename,
		/*.port_id =*/ 0,
		/*.capabilities =*/ 0x10, //Host
		/*.address =*/ 0,
		/*.transmit =*/ 0,
	};

	int c;
	//int digit_optind = 0;
	int arg_ok = 0;

	static struct option long_options[] = {
		{"help", no_argument, 0, 'h'},
		{"file", required_argument, 0, 'f'},
		{"interface", required_argument, 0, 'i'},
		{"duplex", required_argument, 0, 0},
		{"platform", required_argument, 0, 0},
		{"send-hello", no_argument, &conf.transmit, 1},
		{"ttl", required_argument, 0, 0},
		{"port-id", required_argument, 0, 0},
		{"device-id", required_argument, 0, 0},
		{"software-version", required_argument, 0, 0},
		{"capabilities", required_argument, 0, 0},
		{"address", required_argument, 0, 0},
		{0,0,0,0}
	};

	while(1) {
		//int this_option_optind = optind ? optind : 1;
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
			case 3:
				conf.duplex = strcmp("full", optarg) ? 1 : (strcmp("half", optarg) ? 0 : -1);
				if (conf.duplex == -1) {
					fprintf(stderr, "invalid value for duplex parameter use [half|full]\n");
					exit(1);
				}
				break;
			case 4:
				conf.platform = optarg; break;
			case 5:
				conf.transmit = 1; break;
			case 6:
				conf.ttl = strtol(optarg, NULL, 0); break;
			case 7:
				conf.port_id = optarg; break;
			case 8:
				conf.dev_id = optarg; break;
			case 9: conf.sw_version = optarg; break;

			//case 9: conf = optarg; break;
			case 11:
				if (inet_pton(AF_INET, optarg, &conf.address) != 1) {
					fprintf(stderr, "invalid value for address parameter\n");
					exit(1);
				};
				break;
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
			arg_ok = 'i';
			break;
		case 'f':
			printf("Reading file: %s\n", optarg);
			pcap_file = optarg;
			arg_ok = 'f';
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

	if (arg_ok == 0) {
		printf("Missing parameter! -i\n");
		printf("%s usage:\n-i <rozhraní>\n"
				   "-f|--file <pcap-soubor>\n"
				   "{--send-hello\n"
				   "\t{--ttl <sekundy>}\n\t{--duplex [full|half]}\n\t{--software-version <verze>}\n"
				   "\t{--device-id <identifikátor>}\n\t{--platform <platforma>}\n\t{--port-id <rozhraní>}\n"
				   "\t{--capabilities <integer>}\n\t{--address <IPv4>}\n}",argv[0]);
		return 1;
	}
	// open the interface for live sniffing
	if (!pcap_file) {
		if (!dev) {
			// open the device to sniff data
			if ((dev = pcap_lookupdev(errbuf)) == NULL)
				err(1, "Can't open input device");
		}

		// get IP address and mask of the sniffing interface
		if (pcap_lookupnet(dev, &netaddr, &mask, errbuf) == -1)
			err(1, "pcap_lookupnet() failed");

		if (!conf.port_id) {
			conf.port_id = dev;
		}
		a.s_addr = netaddr;
		printf("Opening interface \"%s\" with net address %s,", dev, inet_ntoa(a));
		b.s_addr = mask;
		printf("mask %s for listening...\n", inet_ntoa(b));

		if ((handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf)) == NULL)
			err(1, "pcap_open_live() failed\n");

	} else {
		conf.transmit = 0;
		if ((handle = pcap_open_offline(pcap_file, errbuf)) == NULL)
			err(1,"Can't open file %s for reading",pcap_file);
	}

	if (conf.transmit) {

		struct ifreq s;

		int fd = socket(PF_INET, SOCK_DGRAM, IPPROTO_IP);
		strcpy(s.ifr_name, dev);
		if (0 == ioctl(fd, SIOCGIFHWADDR, &s)) {
			memcpy(&srcmac[0], s.ifr_addr.sa_data, 6);
		} else {
			perror("Can't get local mac address");
		}
		if (ioctl(fd, SIOCGIFADDR, &s) >= 0) {
			a.s_addr = ((struct sockaddr_in *)&(s.ifr_addr))->sin_addr.s_addr;
		} else {
			perror("Can't get local ip address");
		}

		if (!conf.address) {
			conf.address = a.s_addr;
		}

		cdpPacket.setTTL(conf.ttl);
		cdpPacket.setStrTLV(CDP::TLV_PLATFORM, conf.platform);
		cdpPacket.setStrTLV(CDP::TLV_SOFT_VER, conf.sw_version);
		cdpPacket.setStrTLV(CDP::TLV_DEV_ID, conf.dev_id);
		cdpPacket.setStrTLV(CDP::TLV_PORT_ID, conf.port_id);
		// mask conf.capabilities for CDP range
		cdpPacket.setIntTLV(CDP::TLV_CAP, conf.capabilities & 0x0000007f, 4);

		if (conf.duplex != -2) {
			cdpPacket.setIntTLV(CDP::TLV_DUPLEX, conf.duplex, 1);
		}
		cdpPacket.setAddrTLV(CDP::TLV_ADDR, conf.address);
		cdpPacket.setSrcMac(srcmac/*"\x00\x00\x00\x01\x02\x03"*/);

		std::thread(cdp_send_handler, &cdpPacket, handle, 1, 60).detach();
	}

	struct bpf_program fp;          // the compiled filter
	// compile the filter, allow only cdp or lldp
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

