namespace DRN_FWRA_DwarfFixture {
struct Base {
    unsigned int base_value;
};

struct Derived : public Base {
    unsigned long payload;
};

struct VirtualBase {
    int virtual_value;
};

struct VirtualDerived : virtual public VirtualBase {
    int local_value;
};
}

extern "C" int drn_fwra_cpp_abi_probe(
    DRN_FWRA_DwarfFixture::Derived *value)
{
    return value != nullptr ? static_cast<int>(value->payload) : 0;
}

extern "C" int drn_fwra_cpp_virtual_probe(
    DRN_FWRA_DwarfFixture::VirtualDerived *value)
{
    return value != nullptr ? value->local_value : 0;
}

DRN_FWRA_DwarfFixture::VirtualDerived drn_fwra_virtual_global;
