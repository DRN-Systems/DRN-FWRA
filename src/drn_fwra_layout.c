#include "drn_fwra_layout.h"

static int text_eq(const char *a,const char *b)
{ size_t i=0u;if(a==b)return 1;if(a==NULL||b==NULL)return 0;while(a[i]&&b[i]&&a[i]==b[i])++i;return a[i]=='\0'&&b[i]=='\0'; }
static int text_ok(const char *s){return s!=NULL&&s[0]!='\0';}
static int add_finding(drn_fwra_layout_report_t *r,drn_fwra_layout_finding_code_t code,
    size_t a,size_t b,const char *subject)
{
    drn_fwra_layout_finding_t *f;if(r->finding_count>=DRN_FWRA_LAYOUT_MAX_FINDINGS)return 0;
    f=&r->findings[r->finding_count++];f->code=code;f->severity=DRN_FWRA_SEV_ERROR;
    f->partition_index=a;f->other_partition_index=b;f->subject=subject;++r->error_count;return 1;
}
static size_t artifact_matches(const drn_fwra_release_t *r,const char *component,size_t *found)
{
    size_t i,n=0u,k=0u;
    for(i=0u;i<r->artifact_count;++i) if(text_ok(component)&&text_ok(r->artifacts[i].component_id)&&text_eq(r->artifacts[i].component_id,component)){++n;k=i;}
    if(found!=NULL) *found=k;
    return n;
}
static size_t partition_matches(const drn_fwra_layout_t *l,const char *component,size_t *found)
{
    size_t i,n=0u,k=0u;for(i=0u;i<l->partition_count;++i)if(text_ok(component)&&text_ok(l->partitions[i].component_id)&&text_eq(l->partitions[i].component_id,component)){++n;k=i;}
    if(found!=NULL) *found=k;
    return n;
}
drn_fwra_code_t drn_fwra_audit_flash_layout(const drn_fwra_layout_t *l,
    const drn_fwra_release_t *release,drn_fwra_layout_report_t *r)
{
    size_t i,j;
    if(r==NULL)return DRN_FWRA_E_INVALID_ARGUMENT;
    {uint8_t *p=(uint8_t *)r;size_t n=sizeof(*r);while(n--!=0u)*p++=0u;}
    if(l==NULL||!text_ok(l->layout_id)||l->device_size==0u||l->partition_count==0u||
       l->partition_count>DRN_FWRA_LAYOUT_MAX_PARTITIONS||l->partitions==NULL||
       (l->flags & ~(uint32_t)(DRN_FWRA_LAYOUT_F_REQUIRE_AB_PAIRS|DRN_FWRA_LAYOUT_F_REQUIRE_COMPONENT_COVERAGE|DRN_FWRA_LAYOUT_F_REJECT_GAPS))!=0u||
       (release!=NULL&&(release->artifact_count>DRN_FWRA_MAX_ARTIFACTS||(release->artifact_count!=0u&&release->artifacts==NULL)))||
       ((l->flags&DRN_FWRA_LAYOUT_F_REQUIRE_COMPONENT_COVERAGE)!=0u&&release==NULL))
        return DRN_FWRA_E_INVALID_ARGUMENT;
    r->analysis_complete=1u;
    for(i=0u;i<l->partition_count;++i){const drn_fwra_partition_t *p=&l->partitions[i];uint64_t end;
        ++r->checked_partitions;
        if(!text_ok(p->partition_id)||p->size==0u||p->slot>DRN_FWRA_SLOT_B||
           (p->flags & ~(uint32_t)(DRN_FWRA_PARTITION_F_REQUIRED|DRN_FWRA_PARTITION_F_RECOVERY))!=0u||
           ((p->slot==DRN_FWRA_SLOT_A||p->slot==DRN_FWRA_SLOT_B)&&!text_ok(p->slot_group))){
            r->analysis_complete=0u;if(!add_finding(r,DRN_FWRA_LAYOUT_F_INVALID_PARTITION,i,i,p->partition_id))return DRN_FWRA_E_TOO_MANY_FINDINGS;continue;}
        for(j=0u;j<i;++j)if(text_eq(p->partition_id,l->partitions[j].partition_id))
            if(!add_finding(r,DRN_FWRA_LAYOUT_F_DUPLICATE_ID,i,j,p->partition_id))return DRN_FWRA_E_TOO_MANY_FINDINGS;
        if(p->offset>UINT64_MAX-p->size){if(!add_finding(r,DRN_FWRA_LAYOUT_F_RANGE_OVERFLOW,i,i,p->partition_id))return DRN_FWRA_E_TOO_MANY_FINDINGS;continue;}
        end=p->offset+p->size;
        if(end>l->device_size)if(!add_finding(r,DRN_FWRA_LAYOUT_F_OUT_OF_DEVICE,i,i,p->partition_id))return DRN_FWRA_E_TOO_MANY_FINDINGS;
        if(p->alignment!=0u&&(p->offset%p->alignment!=0u||p->size%p->alignment!=0u))
            if(!add_finding(r,DRN_FWRA_LAYOUT_F_ALIGNMENT,i,i,p->partition_id))return DRN_FWRA_E_TOO_MANY_FINDINGS;
        if(p->erase_block_size!=0u&&(p->offset%p->erase_block_size!=0u||p->size%p->erase_block_size!=0u))
            if(!add_finding(r,DRN_FWRA_LAYOUT_F_ERASE_ALIGNMENT,i,i,p->partition_id))return DRN_FWRA_E_TOO_MANY_FINDINGS;
        for(j=0u;j<i;++j){const drn_fwra_partition_t *q=&l->partitions[j];uint64_t qe;
            if(q->size==0u||q->offset>UINT64_MAX-q->size) continue;
            qe=q->offset+q->size;
            if(p->offset<qe&&q->offset<end)if(!add_finding(r,DRN_FWRA_LAYOUT_F_OVERLAP,i,j,p->partition_id))return DRN_FWRA_E_TOO_MANY_FINDINGS;
        }
        if((l->flags&DRN_FWRA_LAYOUT_F_REQUIRE_AB_PAIRS)!=0u&&text_ok(p->slot_group)){
            size_t ac=0u,bc=0u;uint64_t as=0u,bs=0u;
            for(j=0u;j<l->partition_count;++j){const drn_fwra_partition_t *q=&l->partitions[j];if(text_eq(q->slot_group,p->slot_group)){if(q->slot==DRN_FWRA_SLOT_A){++ac;as=q->size;}if(q->slot==DRN_FWRA_SLOT_B){++bc;bs=q->size;}}}
            if(ac!=1u||bc!=1u){if(!add_finding(r,DRN_FWRA_LAYOUT_F_AB_PAIR_MISSING,i,i,p->slot_group))return DRN_FWRA_E_TOO_MANY_FINDINGS;}
            else if(as!=bs){if(!add_finding(r,DRN_FWRA_LAYOUT_F_AB_SIZE_MISMATCH,i,i,p->slot_group))return DRN_FWRA_E_TOO_MANY_FINDINGS;}
        }
    }
    if((l->flags&DRN_FWRA_LAYOUT_F_REJECT_GAPS)!=0u){
        /* Sort intervals by offset without mutating caller data. Leading and
         * trailing gaps are intentionally ignored; only internal gaps fail. */
        uint64_t cursor=0u;size_t steps=0u;uint8_t processed[DRN_FWRA_LAYOUT_MAX_PARTITIONS]={0};
        while(steps<l->partition_count){size_t best=SIZE_MAX;uint64_t best_off=UINT64_MAX,best_end=0u;
            for(i=0u;i<l->partition_count;++i){const drn_fwra_partition_t *p=&l->partitions[i];uint64_t e;
                if(processed[i]||p->size==0u||p->offset>UINT64_MAX-p->size)continue;
                e=p->offset+p->size;
                if(best==SIZE_MAX||p->offset<best_off||(p->offset==best_off&&i<best)){
                    best=i;best_off=p->offset;best_end=e;}}
            if(best==SIZE_MAX)break;
            processed[best]=1u;
            if(steps!=0u&&best_off>cursor){
                if(!add_finding(r,DRN_FWRA_LAYOUT_F_GAP,best,best,"partition-gap"))return DRN_FWRA_E_TOO_MANY_FINDINGS;
            }
            if(best_end>cursor)cursor=best_end;
            ++steps;
        }
    }
    if(release!=NULL&&(l->flags&DRN_FWRA_LAYOUT_F_REQUIRE_COMPONENT_COVERAGE)!=0u){
        for(i=0u;i<release->artifact_count;++i){size_t pi=0u;size_t m=partition_matches(l,release->artifacts[i].component_id,&pi);
            if(m==0u){if(!add_finding(r,DRN_FWRA_LAYOUT_F_COMPONENT_MISSING,i,i,release->artifacts[i].component_id))return DRN_FWRA_E_TOO_MANY_FINDINGS;}
            else if(m!=1u){if(!add_finding(r,DRN_FWRA_LAYOUT_F_COMPONENT_AMBIGUOUS,i,pi,release->artifacts[i].component_id))return DRN_FWRA_E_TOO_MANY_FINDINGS;}
            else {size_t ai=0u;const drn_fwra_partition_t *p=&l->partitions[pi];size_t am=artifact_matches(release,p->component_id,&ai);
                if(am==1u){++r->mapped_artifacts;if(release->artifacts[ai].payload_size>p->size)if(!add_finding(r,DRN_FWRA_LAYOUT_F_PAYLOAD_TOO_LARGE,pi,ai,p->partition_id))return DRN_FWRA_E_TOO_MANY_FINDINGS;}
                else if(am>1u){if(!add_finding(r,DRN_FWRA_LAYOUT_F_COMPONENT_AMBIGUOUS,pi,ai,p->component_id))return DRN_FWRA_E_TOO_MANY_FINDINGS;}}
        }
        for(i=0u;i<l->partition_count;++i)if((l->partitions[i].flags&DRN_FWRA_PARTITION_F_REQUIRED)!=0u){
            size_t ai=0u;size_t matches;
            if(!text_ok(l->partitions[i].component_id)) {
                if(!add_finding(r,DRN_FWRA_LAYOUT_F_COMPONENT_MISSING,i,i,l->partitions[i].partition_id))return DRN_FWRA_E_TOO_MANY_FINDINGS;
                continue;
            }
            matches=artifact_matches(release,l->partitions[i].component_id,&ai);
            if(matches==0u){if(!add_finding(r,DRN_FWRA_LAYOUT_F_COMPONENT_MISSING,i,i,l->partitions[i].component_id))return DRN_FWRA_E_TOO_MANY_FINDINGS;}
            else if(matches>1u){if(!add_finding(r,DRN_FWRA_LAYOUT_F_COMPONENT_AMBIGUOUS,i,ai,l->partitions[i].component_id))return DRN_FWRA_E_TOO_MANY_FINDINGS;}
        }
    }
    r->layout_valid=(uint8_t)(r->analysis_complete!=0u&&r->error_count==0u);return DRN_FWRA_OK;
}
