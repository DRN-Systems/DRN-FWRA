#include "drn_fwra_sbom_json.h"
#include <stdio.h>

#define INPUT_MAX (1024u * 1024u)
static uint8_t input[INPUT_MAX];
static drn_fwra_sbom_json_workspace_t workspace;

int main(int argc,char **argv)
{
    FILE *f;size_t n;const drn_fwra_sbom_t *sbom=NULL;drn_fwra_sbom_json_status_t st;size_t i;
    if(argc!=2){(void)fprintf(stderr,"usage: %s <spdx-2.3-or-cyclonedx-json>\n",argv[0]);return 2;}
    f=fopen(argv[1],"rb");if(f==NULL){(void)perror("fopen");return 2;}
    n=fread(input,1u,sizeof(input),f);
    if(ferror(f)||!feof(f)){(void)fprintf(stderr,"input exceeds 1 MiB or read failed\n");fclose(f);return 2;}
    fclose(f);
    st=drn_fwra_sbom_parse_json(input,n,&workspace,&sbom);
    if(st!=DRN_FWRA_SBOM_JSON_OK){(void)fprintf(stderr,"SBOM parse failed: %d\n",(int)st);return 1;}
    (void)printf("format=%s document=%s components=%zu\n",
        sbom->source_format==DRN_FWRA_SBOM_FORMAT_SPDX?"SPDX-2.3":"CycloneDX JSON",
        sbom->document_id!=NULL?sbom->document_id:"(none)",sbom->component_count);
    for(i=0u;i<sbom->component_count;++i)
        (void)printf("%s version=%s mapped=%llu dependencies=%zu hash=%s\n",
            sbom->components[i].component_id,
            sbom->components[i].version_text!=NULL?sbom->components[i].version_text:"(none)",
            (unsigned long long)sbom->components[i].version,
            sbom->components[i].dependency_count,
            sbom->components[i].hash!=NULL?"SHA-256":"unavailable");
    return 0;
}
