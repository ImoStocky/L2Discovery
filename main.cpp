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
#include <ifaddrs.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>     //ifreq

#include "cdpPacket.h"
#include "lldpPacket.h"

#ifndef PCAP_ERRBUF_SIZE
#define PCAP_ERRBUF_SIZE 256
#endif

#define SIZE_ETHERNET 14       // offset of Ethernet header to L3 protocol
#define SIZE_LLC 8

#define ETHERTYPE_LLDP 0x88cc

#define CLOCKID CLOCK_REALTIME
#define SIG SIGRTMIN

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
pcap_t *handle;
class CDP cdpPacket;

void cdp_send_handler(int sig, siginfo_t *si, void* uc)
{
	if (sig == SIG) {
		cdpPacket.send(handle);
	}
	return;
}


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

	char *dev = NULL;                      // input device
	struct in_addr a, b;
	bpf_u_int32 netaddr;            // network address configured at the input device
	bpf_u_int32 mask;               // network mask of the input device
	char srcmac[6];
	char* pcap_file = NULL;
	//struct sigaction action;

	//sigemptyset(&action.sa_mask);
	//action.sa_flags = 0;
	//action.sa_handler = term_signal_handler;
	//sigaction(SIGINT, &action, NULL);l

	//Declarations for timer
	timer_t timerid;
	struct sigevent sev;
	struct itimerspec its;
	long long freq_secs;
	sigset_t sig_mask;
	struct sigaction sa;

	uname(&machine_uname);
	char unamea[sizeof(struct utsname)] = {0};
	snprintf(unamea, sizeof(struct utsname), "%s %s %s %s %s",
		machine_uname.sysname, machine_uname.nodename, machine_uname.release, machine_uname.version, machine_uname.machine);


	struct l2dp_config conf = {
		/*.platform =*/ (char *) &machine_uname.sysname,
		/*.sw_version =*/ (char *) &unamea[0],
		/*.ttl =*/ 180,
		/*.duplex =*/ -2,
		/*.dev_id =*/ (char *) &machine_uname.nodename,
		/*.port_id =*/ 0,
		/*.capabilities =*/ 0x10, //Host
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
			case 3:
				conf.duplex = strcmp("full", optarg) ? 1 : (strcmp("half", optarg) ? 0 : -1); break;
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
			case 11: //TODO:check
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
	if (!pcap_file) {
		if (!dev) {
			// open the device to sniff data
			if ((dev = pcap_lookupdev(errbuf)) == NULL)
				err(1, "Can't open input device");
		}

		// get IP address and mask of the sniffing interface
		if (pcap_lookupnet(dev, &netaddr, &mask, errbuf) == -1)
			err(1, "pcap_lookupnet() failed");

		if (conf.duplex == -2) {
			//Get interface duplex;
			conf.duplex = 0;
		}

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
		if ((handle = pcap_open_offline(pcap_file, errbuf)) == NULL)
			err(1,"Can't open file %s for reading",pcap_file);
	}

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

	if (conf.transmit) {
		cdpPacket.setTTL(conf.ttl);
		cdpPacket.setStrTLV(CDP::TLV_PLATFORM, conf.platform, strlen(conf.platform));
		cdpPacket.setStrTLV(CDP::TLV_SOFT_VER, conf.sw_version, strlen(conf.sw_version));
		cdpPacket.setStrTLV(CDP::TLV_DEV_ID, conf.dev_id, strlen(conf.dev_id));
		cdpPacket.setStrTLV(CDP::TLV_PORT_ID, conf.port_id, strlen(conf.port_id));
		cdpPacket.setIntTLV(CDP::TLV_CAP, conf.capabilities, 4);
		cdpPacket.setIntTLV(CDP::TLV_DUPLEX, conf.duplex, 1);
		cdpPacket.setAddrTLV(CDP::TLV_ADDR, conf.address);
		cdpPacket.setSrcMac(srcmac/*"\x00\x00\x00\x01\x02\x03"*/);


		/* Establish handler for timer signal */

		printf("Establishing handler for signal %d\n", SIG);
		sa.sa_flags = SA_SIGINFO;
		sa.sa_sigaction = cdp_send_handler;
		sigemptyset(&sa.sa_mask);
		if (sigaction(SIG, &sa, NULL) == -1) {
			perror("While setting timer for cdp");
			exit(EXIT_FAILURE);
		}

		/* Block timer signal temporarily */
		/*printf("Blocking signal %d\n", SIG);
		sigemptyset(&sig_mask);
		sigaddset(&sig_mask, SIG);
		if (sigprocmask(SIG_SETMASK, &mask, NULL) == -1)
			errExit("sigprocmask");
		/* Unlock the timer signal, so that timer notification
		   can be delivered */
		/*printf("Unblocking signal %d\n", SIG);
		if (sigprocmask(SIG_UNBLOCK, &sig_mask, NULL) == -1)
			errExit("sigprocmask");*/

		/* Create the timer */

		sev.sigev_notify = SIGEV_SIGNAL;
		sev.sigev_signo = SIG;
		sev.sigev_value.sival_ptr = &timerid;
		if (timer_create(CLOCKID, &sev, &timerid) == -1) {
			perror("While setting timer for cdp");
			exit(EXIT_FAILURE);
		}

		/* Start the timer */

		freq_secs = 60;
		its.it_value.tv_sec = freq_secs;
		its.it_value.tv_nsec = 0;
		its.it_interval.tv_sec = its.it_value.tv_sec;
		its.it_interval.tv_nsec = its.it_value.tv_nsec;

		if (timer_settime(timerid, 0, &its, NULL) == -1) {
			perror("While setting timer for cdp");
			exit(EXIT_FAILURE);
		}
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

