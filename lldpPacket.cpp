/**
 * \file lldpPacket.cpp
 * \author Imrich Štoffa
 * \brief implementation of lldp protocol printing
 * \note No neighbor database, no message construction is implemented
 */

#include "lldpPacket.h"

#include <cstdint>
#include <netinet/in.h>
#include <net/ethernet.h>

// port subtypes names
const char* LLDP::port_subtype_str[9]={
	"Reserved",
	"Interface alias",
	"Port component",
	"MAC address",
	"Network address",
	"Interface name",
	"Agent circuit ID",
	"Locally assigned",
	"",
};

// chasis subtypes names
const char* LLDP::chasis_subtype_str[9]={
	"Reserved",
	"Chasis component",
	"Interface alias",
	"Port component",
	"MAC address",
	"Network address",
	"Interface name",
	"Locally assigned",
	"",
};

// capabilities strings
const char* LLDP::capability_str[12]={
	"Other",
	"Repeater",
	"MAC bridge",
	"WLAN AP",
	"Router",
	"Phone",
	"DOCSIS wired device",
	"Station only",
	"CVLAN",
	"SVLAN",
	"TPMR",
	"Unknown",
};

// set of known lldpdu and their names
const std::map<enum LLDP::TLV, const char* > LLDP::tlv_name = {
{TLV_END, "End of LLDPU"},
{TLV_CHASIS_ID, "Chasis Subtype"},
{TLV_PORT_ID, "Port Subtype"},
{TLV_TTL, "Time To Live"},
{TLV_PORT_DESCR, "Port Description"},
{TLV_SYSTEM_NAME, "System Name"},
{TLV_SYSTEM_DESCRIPTION, "Port Description"},
{TLV_SYSTEM_CAP, "Capabilities"},
{TLV_MGMT_ADDR, "Management Address"}
};

struct port_id {
	uint8_t type;
	uint8_t data[1];
};

struct cap {
	uint16_t capable;
	uint16_t enabled;
};

struct mgmt_addr {
	uint8_t addr_len;
	uint8_t addr_subtype;
	uint8_t addr[1];
	uint8_t if_subtype;
	uint32_t if_number;
	uint8_t oid_len;
	uint8_t oid[1];
};

struct semantic_var {
	uint8_t subtype;
	uint8_t data[0];
};

// tested only on little endian version
struct lldp_tlv {
	union{
	struct{
	uint16_t length  :9;
	uint8_t type     :7;
	};
	uint16_t data;
	};
}__attribute__ ((__packed__));

struct lldp_packet {
	struct ether_header eth;
	struct lldp_tlv lldp_data;
}__attribute__ ((__packed__));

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

static void print_str(char* base, int len)
{
	printf("\"%.*s\"", len, base);
}

void print_tlv_str(struct lldp_tlv *base)
{
	struct lldp_tlv x;
	x.data = ntohs(base->data);
	print_str((char*)(base+1), (x.length));
}

void LLDP::print_mgmt_addr(struct lldp_tlv *base) {

	struct lldp_tlv x;
	x.data = ntohs(base->data);
	struct mgmt_addr* data = (struct mgmt_addr*)(base + 1);
	printf(ind);
	printf("Address subtype: ");
	if(data->addr_subtype == 1) {
		printf("IPv4\n%sAddress: ",ind);
		if(data->addr_len == 5){
			printf("%hhu.%hhu.%hhu.%hhu", data->addr[0], data->addr[1], data->addr[2], data->addr[4]);
		} else {
			print_raw((char*)(&data->addr[0]), data->addr_len-1);
		}
	} else {printf("0x%hhx\nRaw Mgmt Address: ", data->addr_subtype);
		print_raw((char*)(&data->addr[0]), data->addr_len-1);
	}
	data = (struct mgmt_addr*)((char*)base + data->addr_len);
	printf("\n%s", ind);
	printf("Interface subtype: %s (%hhu)",
		   LLDP::chasis_subtype_str[data->if_subtype < 8 ? data->if_subtype : 8], data->if_subtype);
	printf("\n%s", ind);
	printf("If number: %d\n", ntohl(data->if_number));
	if (data->oid_len > 0) {
		printf("OID: ");
		print_raw((char*)&data->oid[0], data->oid_len);
	}
}

void LLDP::print_port_subtype(struct lldp_tlv *base)
{
	struct lldp_tlv x;
	x.data = ntohs(base->data);
	struct semantic_var* port_subt = (struct semantic_var*)(base + 1);
	printf(ind);
	printf("Subtype: %s (%hhu)\n",
		   port_subtype_str[port_subt->subtype], port_subt->subtype);
	printf(ind);
	print_str((char*)&port_subt->data[0], x.length-1);
}

void LLDP::print_chasis_id(struct lldp_tlv *base)
{
	struct lldp_tlv x;
	x.data = ntohs(base->data);
	struct semantic_var* chasis = (struct semantic_var*)(base + 1);
	printf(ind);
	printf("Chasis Id Subtype: %s (%hhu) ",
		   LLDP::chasis_subtype_str[chasis->subtype < 8 ? chasis->subtype : 8], chasis->subtype);
	print_raw((char*)&chasis->data[0], x.length-1);
}

void LLDP::print_capabilities(struct lldp_tlv *base)
{
	struct lldp_tlv x;
	x.data = ntohs(base->data);
	uint16_t* tmp = ((uint16_t*)(base + 1));
	uint16_t cap = ntohs(tmp[0]);
	uint16_t enabled = ntohs(tmp[1]);
	printf(ind);
	for (int x = 0; x < 16; x++) {
		if (cap & 1) {
			printf("%s[%c],", LLDP::capability_str[x<11?x:11], (enabled&1)?'x':' ');
		}
		cap >>= 1;
		enabled >>= 1;
	}
}

void LLDP::printPacket(char *data, enum TLV spec)
{
	struct lldp_packet* pack = (struct lldp_packet*) data;
	struct lldp_tlv* tlv = &pack->lldp_data;

	printf("Link Layer Discovery Protocol\n");
	struct lldp_tlv x;
	x.data = ntohs(tlv->data);
	while (x.type != (uint8_t)TLV_END) {

		if(spec == x.type || spec == TLV_END) {
			try {
			printf("%s (0x%x):\n", tlv_name.at((enum TLV)(x.type)), x.type);
			} catch (std::out_of_range) {
				printf("%s (0x%x):\n", "Unknown", x.type);
			}

			switch (x.type) {
			case TLV_PORT_ID:
				print_port_subtype(tlv);
				break;
			case TLV_CHASIS_ID:
				print_chasis_id(tlv);
				break;
			case TLV_MGMT_ADDR:
				print_mgmt_addr(tlv);
				break;
			case TLV_PORT_DESCR:
			case TLV_SYSTEM_NAME:
			case TLV_SYSTEM_DESCRIPTION:
				printf(ind);
				print_tlv_str(tlv);
				break;
			case TLV_TTL:
				if(x.length == 2) {
					printf(ind);
					printf("%hu seconds", ntohs(*((uint16_t*)(tlv+1))));
				}
				break;
			case TLV_SYSTEM_CAP:
				print_capabilities(tlv);
				break;
			default:
				print_raw((char*)(tlv+1), x.length);

			}
			printf("\n");
		}
		tlv = (struct lldp_tlv*) (((u_char*)(tlv+1)) + x.length);
		x.data = ntohs(tlv->data);
	}
}

