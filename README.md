# EChat: Raw Ethernet Chat

EChat is a small two-way chat program that sends messages directly in custom Ethernet frames (EtherType 0x88B5). It uses MAC addresses and does not use IP, TCP, or UDP.

## Requirements

- Python 3
- Scapy: python3 -m pip install scapy
- Linux with permission to open raw Ethernet sockets (run with sudo)

Both computers must be connected to the same Ethernet Layer 2 network. Find each computer’s interface name and MAC address with ip link.

## Run

On each computer, replace the interface and peer MAC with the local interface and the other computer’s MAC:

    sudo python3 EChat.py --iface eth0 --chat 12:34:56:78:9a:bc

Run the command on both sides at the same time. Type messages to chat; enter /quit to exit. The peer MAC is the other computer’s hardware address.
 
