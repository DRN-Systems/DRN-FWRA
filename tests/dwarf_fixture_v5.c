typedef struct DRN_DwarfV5Probe {
    unsigned int marker;
} DRN_DwarfV5Probe;
int drn_dwarf_v5_probe(DRN_DwarfV5Probe *probe) { return probe != 0 ? (int)probe->marker : -1; }
