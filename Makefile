CXXFLAGS = -std=c++11 -Wall
LDFLAGS = -lpthread -lpcap

myL2monitor: main.cpp lldpPacket.cpp cdpPacket.cpp
	$(CXX) $(CXXFLAGS) -o $@ main.cpp lldpPacket.cpp cdpPacket.cpp $(LDFLAGS)