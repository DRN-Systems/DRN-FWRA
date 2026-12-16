typedef struct DRN_Packet {
    unsigned int id;
    unsigned int flags;
    unsigned char payload[8];
} DRN_Packet;

typedef union DRN_Value {
    unsigned int u32;
    unsigned char bytes[4];
} DRN_Value;

int drn_packet_send(DRN_Packet *packet, unsigned int length)
{
    return packet != 0 ? (int)(packet->id + length) : -1;
}

int drn_packet_status(void)
{
    return 0;
}

int drn_packet_flush(DRN_Packet *packet)
{
    return packet != 0 ? (int)packet->flags : -1;
}
