#include "drn_fwra_elf_abi.h"
#include <stdio.h>
#include <stdlib.h>

static uint8_t *read_file(const char *path,size_t *size)
{
    FILE *f=fopen(path,"rb");long n;uint8_t *p;
    if(f==NULL)return NULL;
    if(fseek(f,0,SEEK_END)!=0){fclose(f);return NULL;}
    n=ftell(f);if(n<=0||n>64L*1024L*1024L){fclose(f);return NULL;}
    if(fseek(f,0,SEEK_SET)!=0){fclose(f);return NULL;}
    p=(uint8_t *)malloc((size_t)n);if(p==NULL){fclose(f);return NULL;}
    if(fread(p,1u,(size_t)n,f)!=(size_t)n){free(p);fclose(f);return NULL;}
    fclose(f);*size=(size_t)n;return p;
}
int main(int argc,char **argv)
{
    uint8_t *old_b,*new_b;size_t old_n=0u,new_n=0u;drn_fwra_elf_abi_workspace_t *ws;
    drn_fwra_elf_abi_report_t report;drn_fwra_elf_status_t st;
    if(argc!=3){(void)fprintf(stderr,"usage: %s <previous.elf> <candidate.elf>\n",argv[0]);return 2;}
    old_b=read_file(argv[1],&old_n);new_b=read_file(argv[2],&new_n);
    if(old_b==NULL||new_b==NULL){(void)fprintf(stderr,"failed to read ELF inputs (max 64 MiB each)\n");free(old_b);free(new_b);return 2;}
    ws=(drn_fwra_elf_abi_workspace_t *)malloc(sizeof(*ws));
    if(ws==NULL){free(old_b);free(new_b);return 2;}
    st=drn_fwra_elf_compare_abi(old_b,old_n,new_b,new_n,ws,&report);
    if(st!=DRN_FWRA_ELF_OK){(void)fprintf(stderr,"ELF analysis failed: %d\n",(int)st);free(ws);free(old_b);free(new_b);return 1;}
    (void)printf("exports: %zu -> %zu; added=%zu removed=%zu changed=%zu\n",
        report.previous_export_count,report.candidate_export_count,
        report.added_symbols,report.removed_symbols,report.changed_symbols);
    (void)printf("analysis_complete=%u abi_surface_equal=%u flags=0x%08x\n",
        report.comparison_complete,report.abi_surface_equal,report.flags);
    free(ws);free(old_b);free(new_b);return report.abi_surface_equal?0:1;
}
