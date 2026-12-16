typedef struct DRN_Packet {
    unsigned int id;
    unsigned short flags;
    unsigned char payload[8];
} DRN_Packet;

typedef union DRN_Value {
    unsigned int u32;
    unsigned char bytes[4];
} DRN_Value;

int drn_packet_send(DRN_Packet *packet, unsigned long length)
{
    return packet != 0 ? (int)(packet->id + length) : -1;
}

static int drn_private_helper(int value)
{
    return value + 1;
}

int drn_packet_status(void)
{
    return drn_private_helper(0);
}

/* Additional symbols ensure the ET_REL fixture contains a non-empty DWARF CU. */
int drn_fixture_relocatable_probe(int value)
{
    struct DRN_Packet packet;
    packet.id = (unsigned int)value;
    packet.flags = 1u;
    packet.payload[0] = 0u;
    return (int)packet.id + (int)packet.flags + (int)packet.payload[0];
}
