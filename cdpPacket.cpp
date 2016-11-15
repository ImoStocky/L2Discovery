/**
 * \file cdpPacket.cpp
 * \author Imrich Štoffa
 * \brief implementation of cdp protocol
 * Supports formatting of string, number, capabilities, ipv4 address, and prefix tlvs
 * messages can be constructed from string, number, capabilities, ipv4 address tlvs
 * \note No neighbor database is implemented
 */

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

// string names for cdp capabilities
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

// names for tlv ids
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

// llc protocol encapsulation
static const struct llc_header llc_cdp = {
	0xaa, 0xaa, 0x03, 0x00,
	0x00, 0x0c, 0x0020
};

// message structures, network-host conversions are necassary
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
	uint8_t proto;             // Dynamic element, length depends on proto_len value
	uint16_t addr_len;         // Position recalculation is necessary (normal offset in structure + proto_len - 1)
	u_char addr_data[1];       // Dynamic, pos recalculation is necessary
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

// crc function retrieved from rfc
uint16_t rfc_crc16(const char* addr, unsigned count)
{
	/* Compute Internet Checksum for "count" bytes
	 *         beginning at location "addr".
	 */
	register long sum = 0;

	while( count > 1 )  {
		/*  This is the inner loop */
		sum += ntohs(*(unsigned short *)addr);
		addr += 2;
		count -= 2;
	}

	/*  Add left-over byte, if any */
	if( count > 0 )
		sum += * (unsigned char *) addr;

	/*  Fold 32-bit sum to 16 bits */
	while (sum>>16)
		sum = (sum & 0xffff) + (sum >> 16);

	return sum;
}

static void print_raw(char* base, int len)
{
	int x = 0;
	while(x < len){
		if ((x & 0x7) == 0x0 && x) {
			printf("\n");
		}
		printf("%02hhx ",*(base + x++));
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

void CDP::print_capabilities(struct cdp_tlv *base)
{
	uint32_t* tmp = (uint32_t *)(base+1);

	if (ntohs(base->length) == 8) {
		uint32_t data = ntohl(tmp[0]);

		for (int x = 0; x < 32 && data; x++) {
			if (data&1) {
				printf("%s(0x%x),", cap_enum_str[x < 7 ? x : 7], 1 << x);
			}
			data >>= 1;
		}
	} else {
		printf("Unexpected size, data dump: ");
		print_raw((char*)tmp, ntohs(base->length));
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
		printf("Protocol type (0x%x): %s, ", proto_type, proto_type == 0x01 ? "NLPID" : "Unknown");
		offset += address_tlv_decode(rec, &proto_type, &proto, &addr, &addr_len);
		if (proto_type == 0x01) {
			printf("Protocol (0x%x): %s, Address: ", proto, proto == 0xcc ? "IP" : "Unknown");
			if (proto == 0xcc) {
				inet_ntop(AF_INET, addr, &ip_str[0], INET_ADDRSTRLEN);
				printf("%s", ip_str);
			} else { print_raw(addr, addr_len); }
		} else {
			printf("Data dump:\n");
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

CDP::CDP()
{
	tlv_map.clear();
	struct cdp_packet* data = (struct cdp_packet*) this->data;
	data_len = sizeof(struct ether_header) + sizeof(struct llc_header) + sizeof(struct cdp_header);
	memcpy(&data->llc, &llc_cdp, sizeof(struct llc_header));
	memcpy((char*)&data->eth.ether_dhost, "\x01\x00\x0c\xcc\xcc\xcc", 6);
	//Defaut
	data->cdp.version = 2;
	data->cdp.ttl = 180;
	data->cdp.checksum = 0;
	changed = 1; //Calculate dependant fields on send();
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

			try {
				auto x = tlv_name.at((enum CDP::TLV)ntohs(tlv->type));
				printf("%s (0x%hx):\n", x, ntohs(tlv->type));
			} catch (std::out_of_range) {
				printf("%s (0x%hx):\n", "Unknown", ntohs(tlv->type));
			}
			printf(ind);
			switch (ntohs(tlv->type)){
			case TLV_ADDR:
			case TLV_MGMT_ADDR:
				//For some reason if output is grepped, address type changes to unknown
				print_address_tlv(tlv);
				break;
			case TLV_CAP:
				print_capabilities(tlv);
				break;
			case TLV_DUPLEX:
				printf("%lu - %s", get_tlv_number(tlv), get_tlv_number(tlv) ? "Full" : "Half");
				break;
			case TLV_IP_PREFIX:
				print_prefixes_tlv(tlv);
				break;
			case TLV_LOCATION:
				printf("Data dump:\n");
				print_raw((char*)(tlv+1), ntohs(tlv->length));
				break;
			case TLV_NATIVE_VLAN:
				printf("Data dump:\n");
				print_raw((char*)(tlv+1), ntohs(tlv->length));
				break;
			case TLV_DEV_ID:
			case TLV_PLATFORM:
			case TLV_PORT_ID:
			case TLV_SOFT_VER:
			case TLV_VTP_MGMT:
				print_tlv_str(tlv);
				break;
			default:
				printf("Data dump:\n");
				print_raw((char*)(tlv+1), ntohs(tlv->length));
			}
			printf("\n");
		}
		tlv = (cdp_tlv*) (((u_char*)tlv) + ntohs(tlv->length));
	}
	printf("\n");
}

// set string type tlv, the tlv number used as parameter MUST be one of those that hold stirng data
size_t CDP::setStrTLV(enum TLV type, char* str)
{
	struct cdp_tlv* tlv = (struct cdp_tlv*)(data+data_len);

	int max = 255 - sizeof(cdp_tlv);

	if (tlv_map.find((enum CDP::TLV)type) == tlv_map.end()) {

		max = strlen(str) > max ? max : strlen(str);

		if (data_len + max + 4 < CDP::pack_maxlen) {
			tlv_map[(enum CDP::TLV)type] = (char*) tlv;

			tlv->length = htons(max + sizeof(struct cdp_tlv));
			tlv->type = htons((int)type);
			memcpy(tlv+1, str, max);
			changed = 1;
			return data_len += max + sizeof(struct cdp_tlv);
		}
	}
	return 0;
}

// Address/Management tlv
size_t CDP::setAddrTLV(enum TLV type, uint32_t ipv4Addr)
{
	struct cdp_tlv* tlv = (struct cdp_tlv*)(data+data_len);
	struct cdp_address_tlv* ainfo = (struct cdp_address_tlv *)(tlv + 1);
	if (tlv_map.find(type) == tlv_map.end()) {

		if (data_len + sizeof(struct cdp_tlv) + sizeof(struct cdp_address_tlv) + 3 < CDP::pack_maxlen) {

			tlv_map[type] = (char*) tlv;

			tlv->length = htons(3 + sizeof(struct cdp_address_tlv) + sizeof(struct cdp_tlv));
			tlv->type = htons((int)type);

			ainfo->number = htonl(1);
			ainfo->data.proto_type = 1;
			ainfo->data.proto_len = 1;
			ainfo->data.proto = 0xcc;
			ainfo->data.addr_len = htons(4);
			memcpy(&ainfo->data.addr_data[0], &ipv4Addr, 4);
			return data_len += sizeof(struct cdp_tlv) + sizeof(cdp_address_tlv) + 3;
		}
	}
	return 0;
}

int CDP::send(pcap_t* handle)
{
	if (changed) {
		struct cdp_packet* data = (cdp_packet *) this->data;
		data->eth.ether_type = htons(data_len-sizeof(ether_header));
		data->cdp.checksum = 0;
		data->cdp.checksum = htons(~rfc_crc16((const char *) &data->cdp, data_len - sizeof(ether_header) - sizeof(llc_header)));
		changed = 0;
	}
	return pcap_inject(handle, (const void*)data, data_len);

}

void CDP::setSrcMac(char *src)
{
	struct cdp_packet* data = (struct cdp_packet*) this->data;
	memcpy(&data->eth.ether_shost, src, 6);
}

void CDP::setTTL(uint8_t seconds)
{
	struct cdp_packet* data = (struct cdp_packet*) this->data;
	if (data->cdp.ttl != seconds) {
		data->cdp.ttl = seconds;
		changed = 1;
	}
}
// set numeric type tlv, eg. duplex or capabilities tlv
size_t CDP::setIntTLV(enum TLV type, uint32_t num, int len)
{
	struct cdp_tlv* tlv = (struct cdp_tlv*)(data+data_len);
	uint32_t converted = 0;

	switch (len) {
	case 1: converted = (uint8_t)num; break;
	case 2: converted = htons((uint16_t)num); break;
	case 4: converted = htonl(num); break;
	default: return 0;
	}

	if (tlv_map.find(type) == tlv_map.end()) {

		if (data_len + sizeof(struct cdp_tlv) + len < CDP::pack_maxlen) {

			tlv_map[type] = (char*) tlv;

			tlv->length = htons(sizeof(struct cdp_tlv) + len);
			tlv->type = htons((int)type);
			memcpy(tlv+1, &converted, len);
			changed = 1;
			return data_len += sizeof(struct cdp_tlv) + len;
		}
	}
	return 0;
}
