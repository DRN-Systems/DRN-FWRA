#include "drn_fwra_layout.h"
#include <stdio.h>

int main(void)
{
    static const drn_fwra_partition_t partitions[] = {
        {"boot-a","boot-a","boot",0x00000u,0x20000u,0x1000u,0x1000u,DRN_FWRA_SLOT_A,DRN_FWRA_PARTITION_F_REQUIRED},
        {"boot-b","boot-b","boot",0x20000u,0x20000u,0x1000u,0x1000u,DRN_FWRA_SLOT_B,DRN_FWRA_PARTITION_F_REQUIRED},
        {"app-a","app-a","app",0x40000u,0x60000u,0x1000u,0x1000u,DRN_FWRA_SLOT_A,0u},
        {"app-b","app-b","app",0xa0000u,0x60000u,0x1000u,0x1000u,DRN_FWRA_SLOT_B,0u},
        {"recovery","recovery",NULL,0x100000u,0x20000u,0x1000u,0x1000u,DRN_FWRA_NO_SLOT,DRN_FWRA_PARTITION_F_RECOVERY}
    };
    const drn_fwra_layout_t layout={"board-z-layout-v1",0x120000u,partitions,
        sizeof(partitions)/sizeof(partitions[0]),DRN_FWRA_LAYOUT_F_REQUIRE_AB_PAIRS|DRN_FWRA_LAYOUT_F_REJECT_GAPS};
    drn_fwra_layout_report_t report;drn_fwra_code_t st;size_t i;
    st=drn_fwra_audit_flash_layout(&layout,NULL,&report);
    if(st!=DRN_FWRA_OK){(void)fprintf(stderr,"layout API error: %d\n",(int)st);return 2;}
    (void)printf("layout=%s valid=%u checked=%zu findings=%zu\n",layout.layout_id,
        report.layout_valid,report.checked_partitions,report.finding_count);
    for(i=0u;i<report.finding_count;++i)
        (void)printf("finding=%d partition=%zu other=%zu subject=%s\n",
            (int)report.findings[i].code,report.findings[i].partition_index,
            report.findings[i].other_partition_index,
            report.findings[i].subject!=NULL?report.findings[i].subject:"(none)");
    return report.layout_valid?0:1;
}
