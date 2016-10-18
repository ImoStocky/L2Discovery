//
// Created by istoffa on 10/13/16.
//

#ifndef MYL2MONITOR_CDPPACKET_H
#define MYL2MONITOR_CDPPACKET_H

#include <vector>
#include <map>

class CDP {
public: enum TLV {
		TLV_ALL = 0x0,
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
private:
	static const char* cap_enum_str[9];
	static const size_t pack_maxlen = 1500;


	static const std::map<enum TLV, const char* > tlv_name;

	std::map<enum TLV, char*> tlv_map;
	char data[pack_maxlen];
	size_t data_len;
	int changed = true;

	static void print_capabilities(struct cdp_tlv *base);

public:
	size_t setStrTLV(enum TLV type, char* str, int max);
	size_t setAddrTLV(enum TLV type, uint32_t ipv4Addr);
	size_t setIntTLV(enum TLV type, uint32_t num, int len);
	void setSrcMac(char src[6]);
	void setTTL(uint8_t seconds);

	CDP();
	static constexpr const char* ind = "    ";

	static void printPacket(const char *data, enum TLV spec = TLV_ALL);

	int send(pcap_t* handle);
};


#endif //MYL2MONITOR_CDPPACKET_H
