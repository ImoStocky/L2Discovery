//
// Created by istoffa on 10/13/16.
//

#ifndef MYL2MONITOR_CDPPACKET_H
#define MYL2MONITOR_CDPPACKET_H

#include <vector>


class CDP {
	const char cap_enum_str[9][20]={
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

	enum TLV {
		TLV_ALL = 0xffff,
		TLV_DEV_ID = 0x0001,
		TLV_ADDR = 0x0002,
		TLV_PORT_ID = 0x0003,
		TLV_CAP = 0x0004,
		TLV_SOFT_VER = 0x0005,
		TLV_PLATFORM = 0x0006,
		TLV_IP_PREFIX = 0x0007,
		TLV_HELLO = 0x0008, //todo
		TLV_VTP_MGMT = 0x0009,
		TLV_NATIVE_VLAN = 0x000a,
		TLV_DUPLEX = 0x000b,
		TLV_LOCATION = 0x000c,
		TLV_TRUST_BITMAP = 0x0012,
		TLV_UNTRUSTED_PORT_COS = 0x0013,
		TLV_MGMT_ADDR = 0x0016,
	};

	static constexpr const char* ind =  "    ";
	std::vector<char> data;

public:
	static void printPacket(const char *data, enum TLV spec = TLV_ALL);

};


#endif //MYL2MONITOR_CDPPACKET_H
