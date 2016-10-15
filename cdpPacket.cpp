//
// Created by istoffa on 10/13/16.
//

#include <pcap.h>
#include <cstdint>
#include <string>
#include <iostream>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <cstring>
#include <err.h>
#include <net/ethernet.h>
#include <map>

#include "cdpPacket.h"

const char* CDP::cap_enum_str[9]={
"Router",
"Transparent Bridge",
"Source Route Bridge",
"Switch",
"Host",
"IGMP capable",
"Repeater",
"Unknown",
""
};

const std::map<enum CDP::TLV, const char* > CDP::tlv_name = {
	{TLV_ALL, ""},
	{TLV_DEV_ID, "Device-id"},
	{TLV_ADDR, "Address"},
	{TLV_PORT_ID, "Port-id"},
    {TLV_CAP, "Capabilities"},
    {TLV_SOFT_VER, "Software version"},
    {TLV_PLATFORM, "Platform"},
    {TLV_IP_PREFIX, "IP Prefixes"},
    {TLV_HELLO, "Hello Protocol"}, //TODO
    {TLV_VTP_MGMT, "VTP Management Domain"},
    {TLV_NATIVE_VLAN, "Native VLAN"},
    {TLV_DUPLEX, "Duplex"},
    {TLV_LOCATION, "Location"},
    {TLV_TRUST_BITMAP, "Trust Bitmap"},
    {TLV_UNTRUSTED_PORT_COS, "Untrusted Port CoS"},
    {TLV_MGMT_ADDR, "Management Address"}
};

struct llc_header {
	uint8_t DSAP;
	uint8_t SSAP;
	uint8_t control_fld;
	uint8_t org_code[3];
	uint16_t pid;
}__attribute__((__packed__));

static const struct llc_header llc_cdp = {
	0xaa, 0xaa, 0x03, 0x00,
	0x00, 0x0c, 0x2000
};

struct cdp_tlv;

struct cdp_header {
	uint8_t version;
	uint8_t ttl;
	uint16_t checksum;
} __attribute__ ((__packed__));

struct cdp_tlv {
	uint16_t type;
	uint16_t length;
}__attribute__ ((__packed__));

struct addr_info {
	uint8_t proto_type;
	uint8_t proto_len;
	uint8_t proto;
	uint16_t addr_len;
	u_char addr_data[1];
}__attribute__ ((__packed__));

struct cdp_address_tlv {
	uint32_t number;
	struct addr_info data;
}__attribute__ ((__packed__));

struct cdp_numeric_tlv {
	union {
		uint64_t u64[1];
		uint32_t u32[2];
		uint16_t u16[4];
		uint8_t  u8[8];
	};
}__attribute__ ((__packed__));

struct cdp_ip_prefixes_tlv {
	uint32_t ip_addr;
	uint8_t prefix;
}__attribute__ ((__packed__));

struct cdp_packet {
	struct ether_header eth;
	struct llc_header llc;
	struct cdp_header cdp;
	struct cdp_tlv tlv;
}__attribute__ ((__packed__));

static void print_raw(char* base, int len)
{
	printf("0x");
	int x;
	while(x < len){
		printf("%02hhx ",*(base+x++));
	}
}

void print_str(char* base, int len)
{
	printf("\"%.*s\"", len, base);
}

void print_tlv_str(struct cdp_tlv *base)
{
	print_str((char*)(base+1), ntohs(base->length)-4);
}

void print_duplex(uint8_t flags)
{
	printf("%s", flags ? "Full" : "Half");
}

void print_prefixes_tlv(struct cdp_tlv *base)
{
	char ip_str[INET_ADDRSTRLEN];
	struct cdp_ip_prefixes_tlv* data = (struct cdp_ip_prefixes_tlv*)(base+1);
	for (unsigned x = 0; x < (ntohs(base->length)-4)/ sizeof(struct cdp_ip_prefixes_tlv); x++, data++) {
		inet_ntop(AF_INET, &data->ip_addr, &ip_str[0], INET_ADDRSTRLEN);
		if (x) {
			printf(", ");
		}
		printf("%s/%hhu", ip_str, data->prefix);
	}
}

size_t address_tlv_decode(struct addr_info* base, int *proto_type, uint32_t* proto, char** addr, int* addr_len)
{
	size_t offset = 0;
	uint8_t proto_len;

	//Three fixed position elements;
	*proto_type = base->proto_type;
	proto_len = base->proto_len;
	memcpy(proto, &base->proto, proto_len);
	//Recalculate offset of other elements;
	offset += base->proto_len - 1;
	//Shift base structure so that next elements are aligned
	base = (struct addr_info*)((char*)base + offset);
	*addr_len = ntohs(base->addr_len);
	memcpy(*addr, &base->addr_data[0], *addr_len > INET6_ADDRSTRLEN ? INET6_ADDRSTRLEN : *addr_len);
	//Add to offset for total length calculation
	offset += *addr_len - 1;

	//ntoh order variable length caveat
	switch (proto_len) {
	case 1:
		break;
	case 2:
		*proto = ntohs(*proto);
		break;
	case 3:
		*proto = ntohl(*proto);
		*proto >>= 8;
		break;
	default:
		*proto = ntohl(*proto);
	}

	return offset + sizeof(struct addr_info);
}

void print_address_tlv(struct cdp_tlv *base)
{
	char ip_str[INET6_ADDRSTRLEN];
	char* addr;
	int addr_len;

	struct cdp_address_tlv* tlv = (struct cdp_address_tlv*)(base+1);
	struct addr_info* rec = &tlv->data;
	size_t offset = 0;
	int proto_type = 0;
	uint32_t proto;

	unsigned records = htonl(tlv->number);
	for (unsigned x = 0UL; x < records; x++) {
		proto_type = rec->proto_type;
		if (x) { printf ("\n"); }
		printf("Protocol type: %s, ", proto_type == 0x01 ? "NLPID" : "Unknown");
		offset += address_tlv_decode(rec, &proto_type, &proto, &addr, &addr_len);
		if (proto_type == 0x01) {
			printf("Protocol: %s, Address: ", proto == 0xcc ? "IP" : "Unknown");
			if (proto == 0xcc) {
				inet_ntop(AF_INET, addr, &ip_str[0], INET_ADDRSTRLEN);
				printf("%s", ip_str);
			} else { print_raw(addr, addr_len); }
		} else {
			printf("Data dump: ");
			print_raw((char*)rec, offset);
		}

		//Move to next address record
		//Count in for the extra lenght from variable fields
		rec = (struct addr_info*)((char*)tlv + offset);
	}
}

uint64_t get_tlv_number(struct cdp_tlv *base)
{
	uint64_t tmp = 0;
	struct cdp_numeric_tlv* data = (struct cdp_numeric_tlv*)(base+1);
	switch (ntohs(base->length)-4) {
	case 1:
		tmp = data->u8[0];
		break;
	case 2:
		tmp = ntohs(data->u16[0]);
		break;
	case 4:
		tmp = ntohl(data->u32[0]);
		break;
	default:
		warn("Bad integer size in TLV"); break;
	}
	return tmp;
}

void CDP::printPacket(const char *data, enum TLV spec)
{
	struct cdp_packet* packet = (struct cdp_packet*) data;
	struct cdp_tlv* tlv = &packet->tlv;
	size_t len = ntohs(packet->eth.ether_type) - sizeof(struct llc_header) - sizeof(struct cdp_header); //Get length
	printf("Cisco Discovery Protocol\n%sVersion: %hhu\n%sTTL: %hhu\n%sChecksum: 0x%hx\n"
		, ind, packet->cdp.version, ind, packet->cdp.ttl, ind, ntohs(packet->cdp.checksum));

	while((char*)tlv < ((char*)&packet->tlv)+len) {

		if(spec == ntohs(tlv->type) || spec == TLV_ALL) {
			printf("%s (0x%hx):\n", tlv_name.at((enum CDP::TLV)ntohs(tlv->type)), ntohs(tlv->type));
			printf(ind);
			switch (ntohs(tlv->type)){
			case TLV_ADDR:
				//For some reason if output is grepped, address type changes to unknown
				print_address_tlv(tlv);
				break;
			case TLV_MGMT_ADDR:
				//For some reason if output is grepped, address type changes to unknown
				print_address_tlv(tlv);
				break;
			case TLV_CAP:
				printf("%lu - ??", get_tlv_number(tlv));
				break;
			case TLV_DEV_ID:
				print_tlv_str(tlv);
				break;
			case TLV_DUPLEX:
				printf("%lu - %s", get_tlv_number(tlv), get_tlv_number(tlv) ? "Full" : "Half");
				break;
			case TLV_IP_PREFIX:
				print_prefixes_tlv(tlv);
				break;
			case TLV_LOCATION:
				printf("Data dump: ");
				print_raw((char*)(tlv+1), ntohs(tlv->length));
				break;
			case TLV_NATIVE_VLAN:
				printf("Data dump: ");
				print_raw((char*)(tlv+1), ntohs(tlv->length));
				break;
			case TLV_PLATFORM:
				print_tlv_str(tlv);
				break;
			case TLV_PORT_ID:
				print_tlv_str(tlv);
				break;
			case TLV_SOFT_VER:
				print_tlv_str(tlv);
				break;
			case TLV_VTP_MGMT:
				print_tlv_str(tlv);
				break;
			default:
				printf("Data dump: ");
				print_raw((char*)(tlv+1), ntohs(tlv->length));
			}
			printf("\n");
		}
		tlv = (cdp_tlv*) (((u_char*)tlv) + ntohs(tlv->length));
	}
}

