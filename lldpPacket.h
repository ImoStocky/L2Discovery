/**
 * \file lldpPacket.h
 * \author Imrich Štoffa
 * \brief implementation of lldp protocol
 * \note No neighbor database, no message construction is implemented
 */

#ifndef MYL2MONITOR_LLDPPACKET_H
#define MYL2MONITOR_LLDPPACKET_H

#include <map>

class LLDP {
	// lldpdu numbers
	enum TLV {
		TLV_END = 0,
		TLV_CHASIS_ID,
		TLV_PORT_ID,
		TLV_TTL,
		TLV_PORT_DESCR,
		TLV_SYSTEM_NAME,
		TLV_SYSTEM_DESCRIPTION,
		TLV_SYSTEM_CAP,
		TLV_MGMT_ADDR = 8,
		TLV_ENTERPRISE_DEF = 127,
	};
	// lldp capabilities enum - serves to associate names
	enum Cap {
		Other = 0,
		Repeater = 1,
		Brigde = 2,
		WlanAP = 3,
		Router = 4,
		Telephone = 5,
		DOCSIS = 6,
		StationOnly = 7,
		CVLAN = 8,
		SVLAN = 9,
		TPMR = 10,
		Unk = 11
	};

	static const char* port_subtype_str[9];
	static const char* chasis_subtype_str[9];
	static const char* capability_str[12];
	static const std::map<enum TLV, const char* > tlv_name;

	static void print_port_subtype(struct lldp_tlv *base);
	static void print_mgmt_addr(struct lldp_tlv *base);
	static void print_chasis_id(struct lldp_tlv *base);
	static void print_capabilities(struct lldp_tlv *base);

public:
	static constexpr const char* ind =  "    ";

	static void printPacket(char* data, enum LLDP::TLV spec = TLV_END);

};

#endif //MYL2MONITOR_LLDPPACKET_H
