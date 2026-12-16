#include "drn_fwra.h"

static int str_eq(const char *a,const char *b) {
    size_t i=0; if(a==b)return 1; if(!a||!b)return 0;
    while(a[i]&&b[i]) { if(a[i]!=b[i])return 0; i++; }
    return a[i]==b[i];
}
static int str_empty(const char *s) { return !s || !s[0]; }
static int bytes_eq(const uint8_t *a,const uint8_t *b,size_t n) {
    uint8_t d=0; size_t i; for(i=0;i<n;i++)d|=(uint8_t)(a[i]^b[i]); return d==0;
}
static int add_finding(drn_fwra_report_t *r,drn_fwra_finding_code_t code,
                       drn_fwra_severity_t sev,size_t idx,const char *subject) {
    drn_fwra_finding_t *f;
    if(r->finding_count>=DRN_FWRA_MAX_FINDINGS)return 0;
    f=&r->findings[r->finding_count++]; f->code=code; f->severity=sev; f->artifact_index=idx; f->subject=subject;
    if(sev==DRN_FWRA_SEV_ERROR)r->error_count++;
    else if(sev==DRN_FWRA_SEV_WARNING)r->warning_count++;
    return 1;
}
static int range_valid(uint64_t off,uint64_t len,size_t total) {
    if(len==0u || off>(uint64_t)total) return 0;
    return len <= (uint64_t)total-off;
}
static int ranges_overlap(uint64_t a,uint64_t al,uint64_t b,uint64_t bl) {
    /* Called only after each range has passed bounds validation. */
    return (a < b+bl) && (b < a+al);
}
static const drn_fwra_artifact_t *find_component(const drn_fwra_release_t *r,const char *id) {
    size_t i;
    if (str_empty(id)) return (const drn_fwra_artifact_t *)0;
    for (i = 0u; i < r->artifact_count; ++i) {
        if (!str_empty(r->artifacts[i].component_id) &&
            str_eq(r->artifacts[i].component_id, id))
            return &r->artifacts[i];
    }
    return (const drn_fwra_artifact_t *)0;
}
static int artifact_family_ok(const drn_fwra_artifact_t *a,const drn_fwra_policy_t *p) {
    return str_empty(p->target_family) || str_eq(a->target_family,p->target_family);
}
static int artifact_revision_ok(const drn_fwra_artifact_t *a,const drn_fwra_policy_t *p) {
    if(p->hardware_revision < a->hardware_revision_min)return 0;
    if(a->hardware_revision_max && p->hardware_revision > a->hardware_revision_max)return 0;
    return 1;
}
static int artifact_pair_equal(const drn_fwra_artifact_t *a,const drn_fwra_artifact_t *b) {
    return str_eq(a->component_id,b->component_id) && a->version==b->version &&
           a->security_counter==b->security_counter;
}

drn_fwra_code_t drn_fwra_audit(const drn_fwra_release_t *r,const drn_fwra_policy_t *p,drn_fwra_report_t *out) {
    size_t i,j,k; int has_recovery=0;
    if(!r||!p||!out)return DRN_FWRA_E_INVALID_ARGUMENT;
    /* Clear report without relying on memset or another libc symbol. */
    { uint8_t *b=(uint8_t *)out; size_t n=sizeof(*out); while(n--)*b++=0; }
    if(!r->artifacts || r->artifact_count==0u) {
        if(!add_finding(out,DRN_FWRA_F_EMPTY_RELEASE,DRN_FWRA_SEV_ERROR,0,(const char *)0))return DRN_FWRA_E_TOO_MANY_FINDINGS;
        return DRN_FWRA_OK;
    }
    if(r->artifact_count>DRN_FWRA_MAX_ARTIFACTS) {
        if(!add_finding(out,DRN_FWRA_F_RESOURCE_LIMIT,DRN_FWRA_SEV_ERROR,0,(const char *)0))return DRN_FWRA_E_TOO_MANY_FINDINGS;
        return DRN_FWRA_OK;
    }
    if(p->flags & DRN_FWRA_POLICY_F_REQUIRE_SIGNATURE) {
        if(!r->manifest_signature || r->manifest_signature_size==0u) {
            if(!add_finding(out,DRN_FWRA_F_SIGNATURE_MISSING,DRN_FWRA_SEV_ERROR,0,r->manifest_key_id))return DRN_FWRA_E_TOO_MANY_FINDINGS;
        } else if(!r->canonical_manifest || r->canonical_manifest_size==0u || !p->verify_signature) {
            if(!add_finding(out,DRN_FWRA_F_SIGNATURE_VERIFIER_MISSING,DRN_FWRA_SEV_ERROR,0,r->manifest_key_id))return DRN_FWRA_E_TOO_MANY_FINDINGS;
        } else if(!p->verify_signature(p->signature_context,r->canonical_manifest,r->canonical_manifest_size,
                                       r->manifest_signature,r->manifest_signature_size,r->manifest_key_id)) {
            if(!add_finding(out,DRN_FWRA_F_SIGNATURE_INVALID,DRN_FWRA_SEV_ERROR,0,r->manifest_key_id))return DRN_FWRA_E_TOO_MANY_FINDINGS;
        } else out->verified_signatures++;
    }
    for(i=0;i<r->artifact_count;i++) {
        const drn_fwra_artifact_t *a=&r->artifacts[i]; uint8_t digest[32];
        out->checked_artifacts++;
        if(str_empty(a->name)) if(!add_finding(out,DRN_FWRA_F_ARTIFACT_NAME_MISSING,DRN_FWRA_SEV_ERROR,i,a->name))return DRN_FWRA_E_TOO_MANY_FINDINGS;
        if(str_empty(a->component_id)) if(!add_finding(out,DRN_FWRA_F_COMPONENT_ID_MISSING,DRN_FWRA_SEV_ERROR,i,a->name))return DRN_FWRA_E_TOO_MANY_FINDINGS;
        if(a->payload_size==0u) {
            if(!add_finding(out,DRN_FWRA_F_PAYLOAD_EMPTY,DRN_FWRA_SEV_ERROR,i,a->name))return DRN_FWRA_E_TOO_MANY_FINDINGS;
        } else if(!r->container || !range_valid(a->payload_offset,a->payload_size,r->container_size)) {
            if(!add_finding(out,DRN_FWRA_F_PAYLOAD_OUT_OF_RANGE,DRN_FWRA_SEV_ERROR,i,a->name))return DRN_FWRA_E_TOO_MANY_FINDINGS;
        } else {
            drn_fwra_sha256(r->container+(size_t)a->payload_offset,(size_t)a->payload_size,digest);
            if(!bytes_eq(digest,a->expected_sha256,32u)) {
                if(!add_finding(out,DRN_FWRA_F_PAYLOAD_HASH_MISMATCH,DRN_FWRA_SEV_ERROR,i,a->name))return DRN_FWRA_E_TOO_MANY_FINDINGS;
            } else out->verified_payloads++;
        }
        if(!artifact_family_ok(a,p))
            if(!add_finding(out,DRN_FWRA_F_TARGET_MISMATCH,DRN_FWRA_SEV_ERROR,i,a->name))return DRN_FWRA_E_TOO_MANY_FINDINGS;
        if((a->hardware_revision_min || a->hardware_revision_max) && !artifact_revision_ok(a,p))
            if(!add_finding(out,DRN_FWRA_F_HARDWARE_REVISION_MISMATCH,DRN_FWRA_SEV_ERROR,i,a->name))return DRN_FWRA_E_TOO_MANY_FINDINGS;
        if(a->security_counter<p->minimum_security_counter)
            if(!add_finding(out,DRN_FWRA_F_ROLLBACK_INDEX_TOO_LOW,DRN_FWRA_SEV_ERROR,i,a->name))return DRN_FWRA_E_TOO_MANY_FINDINGS;
        if((a->flags & DRN_FWRA_ARTIFACT_F_RECOVERY) &&
           artifact_family_ok(a,p) && artifact_revision_ok(a,p) &&
           a->security_counter>=p->minimum_security_counter &&
           r->container && range_valid(a->payload_offset,a->payload_size,r->container_size)) {
            drn_fwra_sha256(r->container+(size_t)a->payload_offset,(size_t)a->payload_size,digest);
            if(bytes_eq(digest,a->expected_sha256,32u)) has_recovery=1;
        }
        if(a->dependency_count>DRN_FWRA_MAX_DEPENDENCIES_PER_ARTIFACT) {
            if(!add_finding(out,DRN_FWRA_F_RESOURCE_LIMIT,DRN_FWRA_SEV_ERROR,i,a->name))return DRN_FWRA_E_TOO_MANY_FINDINGS;
        } else if(a->dependency_count && !a->dependencies) {
            if(!add_finding(out,DRN_FWRA_F_METADATA_UNVERIFIABLE,DRN_FWRA_SEV_ERROR,i,a->name))return DRN_FWRA_E_TOO_MANY_FINDINGS;
        } else for(k=0;k<a->dependency_count;k++) {
            const drn_fwra_dependency_t *d=&a->dependencies[k];
            const drn_fwra_artifact_t *dep;
            if (str_empty(d->component_id)) {
                if (!add_finding(out, DRN_FWRA_F_METADATA_UNVERIFIABLE,
                                 DRN_FWRA_SEV_ERROR, i, a->name))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
                continue;
            }
            dep=find_component(r,d->component_id);
            if(!dep) {
                if(!add_finding(out,DRN_FWRA_F_DEPENDENCY_MISSING,DRN_FWRA_SEV_ERROR,i,d->component_id))return DRN_FWRA_E_TOO_MANY_FINDINGS;
            } else if(dep->version<d->min_version || (d->max_version && dep->version>d->max_version)) {
                if(!add_finding(out,DRN_FWRA_F_DEPENDENCY_VERSION,DRN_FWRA_SEV_ERROR,i,d->component_id))return DRN_FWRA_E_TOO_MANY_FINDINGS;
            }
        }
        for(j=0;j<i;j++) {
            const drn_fwra_artifact_t *b=&r->artifacts[j];
            if(!str_empty(a->name)&&str_eq(a->name,b->name))
                if(!add_finding(out,DRN_FWRA_F_DUPLICATE_ARTIFACT,DRN_FWRA_SEV_ERROR,i,a->name))return DRN_FWRA_E_TOO_MANY_FINDINGS;
            if(a->payload_size && b->payload_size && r->container &&
               range_valid(a->payload_offset,a->payload_size,r->container_size) &&
               range_valid(b->payload_offset,b->payload_size,r->container_size) &&
               ranges_overlap(a->payload_offset,a->payload_size,b->payload_offset,b->payload_size) &&
               (a->payload_offset!=b->payload_offset || a->payload_size!=b->payload_size)) {
                if(!add_finding(out,DRN_FWRA_F_PAYLOAD_OVERLAP,
                    (p->flags&DRN_FWRA_POLICY_F_REJECT_OVERLAP)?DRN_FWRA_SEV_ERROR:DRN_FWRA_SEV_WARNING,i,a->name))return DRN_FWRA_E_TOO_MANY_FINDINGS;
            }
        }
    }
    if((p->flags&DRN_FWRA_POLICY_F_REQUIRE_RECOVERY) && !has_recovery)
        if(!add_finding(out,DRN_FWRA_F_RECOVERY_MISSING,DRN_FWRA_SEV_ERROR,0,(const char *)0))return DRN_FWRA_E_TOO_MANY_FINDINGS;
    if(p->flags&DRN_FWRA_POLICY_F_REQUIRE_AB_PAIR) {
        for(i=0;i<r->artifact_count;i++) {
            const drn_fwra_artifact_t *a=&r->artifacts[i]; int seen_a=0,seen_b=0; const drn_fwra_artifact_t *pa=0,*pb=0;
            if(a->flags & (DRN_FWRA_ARTIFACT_F_RECOVERY | DRN_FWRA_ARTIFACT_F_OPTIONAL))continue;
            if(str_empty(a->slot_group)||a->slot==DRN_FWRA_NO_SLOT) {
                if(!add_finding(out,DRN_FWRA_F_AB_SLOT_MISSING,DRN_FWRA_SEV_ERROR,i,a->name))return DRN_FWRA_E_TOO_MANY_FINDINGS;
                continue;
            }
            for(j=0;j<r->artifact_count;j++) {
                const drn_fwra_artifact_t *b=&r->artifacts[j];
                if(str_eq(a->slot_group,b->slot_group)&&str_eq(a->component_id,b->component_id)) {
                    if(b->slot==DRN_FWRA_SLOT_A){seen_a=1;pa=b;}
                    if(b->slot==DRN_FWRA_SLOT_B){seen_b=1;pb=b;}
                }
            }
            if(!seen_a||!seen_b) {
                if(!add_finding(out,DRN_FWRA_F_AB_SLOT_MISSING,DRN_FWRA_SEV_ERROR,i,a->slot_group))return DRN_FWRA_E_TOO_MANY_FINDINGS;
            } else if(!artifact_pair_equal(pa,pb)) {
                if(!add_finding(out,DRN_FWRA_F_AB_SLOT_MISMATCH,DRN_FWRA_SEV_ERROR,i,a->slot_group))return DRN_FWRA_E_TOO_MANY_FINDINGS;
            }
        }
    }
    return DRN_FWRA_OK;
}

static size_t count_component_matches(const drn_fwra_release_t *r,
                                      const char *component_id,
                                      size_t *first_index) {
    size_t i, count = 0u;
    if (first_index) *first_index = DRN_FWRA_MAX_ARTIFACTS;
    if (str_empty(component_id) || !r || !r->artifacts) return 0u;
    for (i = 0u; i < r->artifact_count; ++i) {
        if (str_eq(r->artifacts[i].component_id, component_id)) {
            if (count == 0u && first_index) *first_index = i;
            ++count;
        }
    }
    return count;
}

static const drn_fwra_component_rule_t *find_component_rule(
    const drn_fwra_release_profile_t *profile, const char *component_id) {
    size_t i;
    for (i = 0u; i < profile->rule_count; ++i) {
        if (str_eq(profile->rules[i].component_id, component_id))
            return &profile->rules[i];
    }
    return (const drn_fwra_component_rule_t *)0;
}

static int profile_valid(const drn_fwra_release_profile_t *profile) {
    size_t i, j;
    if (!profile) return 0;
    if ((profile->rule_count && !profile->rules) ||
        (profile->conflict_count && !profile->conflicts) ||
        profile->rule_count > DRN_FWRA_MAX_COMPONENT_RULES ||
        profile->conflict_count > DRN_FWRA_MAX_COMPONENT_CONFLICTS ||
        (profile->flags & ~DRN_FWRA_PROFILE_F_REJECT_UNLISTED_COMPONENTS))
        return 0;
    for (i = 0u; i < profile->rule_count; ++i) {
        const drn_fwra_component_rule_t *rule = &profile->rules[i];
        if (str_empty(rule->component_id) ||
            (rule->max_version && rule->min_version > rule->max_version) ||
            (rule->flags & ~(DRN_FWRA_COMPONENT_RULE_F_REQUIRED |
                             DRN_FWRA_COMPONENT_RULE_F_FORBIDDEN)) ||
            ((rule->flags & DRN_FWRA_COMPONENT_RULE_F_REQUIRED) &&
             (rule->flags & DRN_FWRA_COMPONENT_RULE_F_FORBIDDEN)))
            return 0;
        for (j = 0u; j < i; ++j) {
            if (str_eq(rule->component_id, profile->rules[j].component_id))
                return 0;
        }
    }
    for (i = 0u; i < profile->conflict_count; ++i) {
        const drn_fwra_component_conflict_t *conflict = &profile->conflicts[i];
        if (str_empty(conflict->component_id_a) ||
            str_empty(conflict->component_id_b) ||
            str_eq(conflict->component_id_a, conflict->component_id_b))
            return 0;
        for (j = 0u; j < i; ++j) {
            const drn_fwra_component_conflict_t *prior = &profile->conflicts[j];
            if ((str_eq(conflict->component_id_a, prior->component_id_a) &&
                 str_eq(conflict->component_id_b, prior->component_id_b)) ||
                (str_eq(conflict->component_id_a, prior->component_id_b) &&
                 str_eq(conflict->component_id_b, prior->component_id_a)))
                return 0;
        }
    }
    return 1;
}

static int add_profile_finding(drn_fwra_report_t *report,
                               drn_fwra_finding_code_t code,
                               size_t artifact_index,
                               const char *subject) {
    return add_finding(report, code, DRN_FWRA_SEV_ERROR, artifact_index, subject);
}

/* Resolve a capability requirement to one other artifact. Multiple providers
 * are rejected instead of selecting an arbitrary implementation. */
static size_t count_capability_providers(
    const drn_fwra_release_t *release, size_t requester_index,
    const drn_fwra_capability_requirement_t *requirement,
    size_t *provider_index, int *name_seen) {
    size_t i, j, matches = 0u;
    if (provider_index != (size_t *)0) *provider_index = DRN_FWRA_MAX_ARTIFACTS;
    if (name_seen != (int *)0) *name_seen = 0;
    for (i = 0u; i < release->artifact_count; ++i) {
        const drn_fwra_artifact_t *provider = &release->artifacts[i];
        if (i == requester_index ||
            provider->capabilities_provided_count > DRN_FWRA_MAX_CAPABILITIES_PER_ARTIFACT ||
            (provider->capabilities_provided_count != 0u &&
             provider->capabilities_provided == (const drn_fwra_capability_provide_t *)0))
            continue;
        for (j = 0u; j < provider->capabilities_provided_count; ++j) {
            const drn_fwra_capability_provide_t *provided =
                &provider->capabilities_provided[j];
            if (!str_empty(provided->name) &&
                str_eq(provided->name, requirement->name)) {
                if (name_seen != (int *)0) *name_seen = 1;
                if (provided->version >= requirement->min_version &&
                    (!requirement->max_version ||
                     provided->version <= requirement->max_version) &&
                    (str_empty(requirement->provider_component_id) ||
                     str_eq(requirement->provider_component_id, provider->component_id))) {
                    ++matches;
                    if (provider_index != (size_t *)0) *provider_index = i;
                }
            }
        }
    }
    return matches;
}

static size_t count_boot_abi_providers(const drn_fwra_release_t *release,
                                       size_t requester_index,
                                       const drn_fwra_artifact_t *requester,
                                       size_t *provider_index)
{
    size_t i, matches = 0u;
    if (provider_index != (size_t *)0)
        *provider_index = DRN_FWRA_MAX_ARTIFACTS;
    if (str_empty(requester->required_bootloader_abi_id)) return 0u;
    for (i = 0u; i < release->artifact_count; ++i) {
        const drn_fwra_artifact_t *provider = &release->artifacts[i];
        if (i == requester_index ||
            !str_eq(provider->bootloader_abi_id,
                    requester->required_bootloader_abi_id) ||
            provider->bootloader_abi_version < requester->required_bootloader_abi_min ||
            (requester->required_bootloader_abi_max != 0u &&
             provider->bootloader_abi_version > requester->required_bootloader_abi_max))
            continue;
        ++matches;
        if (provider_index != (size_t *)0) *provider_index = i;
    }
    return matches;
}

static int find_dependency_cycle_node(const drn_fwra_release_t *release,
                                      const uint8_t *emitted,
                                      size_t *cycle_index) {
    uint8_t color[DRN_FWRA_MAX_ARTIFACTS];
    size_t stack_node[DRN_FWRA_MAX_ARTIFACTS];
    size_t next_dependency[DRN_FWRA_MAX_ARTIFACTS];
    size_t root, i;
    for (i = 0u; i < release->artifact_count; ++i) color[i] = 0u;
    for (root = 0u; root < release->artifact_count; ++root) {
        size_t stack_count;
        if (emitted[root] || color[root] != 0u) continue;
        stack_count = 1u;
        stack_node[0] = root;
        next_dependency[0] = 0u;
        color[root] = 1u;
        while (stack_count != 0u) {
            size_t frame = stack_count - 1u;
            size_t node = stack_node[frame];
            const drn_fwra_artifact_t *artifact = &release->artifacts[node];
            size_t target_index = DRN_FWRA_MAX_ARTIFACTS;
            size_t matches;
            const char *dependency_id;
            size_t dependency_total =
                (artifact->dependency_count <= DRN_FWRA_MAX_DEPENDENCIES_PER_ARTIFACT &&
                 (!artifact->dependency_count || artifact->dependencies)) ?
                artifact->dependency_count : 0u;
            size_t capability_total =
                (artifact->capabilities_required_count <= DRN_FWRA_MAX_CAPABILITIES_PER_ARTIFACT &&
                 (!artifact->capabilities_required_count || artifact->capabilities_required)) ?
                artifact->capabilities_required_count : 0u;
            size_t boot_abi_total = str_empty(artifact->required_bootloader_abi_id) ? 0u : 1u;
            if (next_dependency[frame] >= dependency_total + capability_total + boot_abi_total) {
                color[node] = 2u;
                --stack_count;
                continue;
            }
            if (next_dependency[frame] < dependency_total) {
                dependency_id = artifact->dependencies[next_dependency[frame]].component_id;
                ++next_dependency[frame];
                if (str_empty(dependency_id)) continue;
                matches = count_component_matches(release, dependency_id,
                                                  &target_index);
            } else if (next_dependency[frame] < dependency_total + capability_total) {
                size_t cap_index = next_dependency[frame] - dependency_total;
                int name_seen = 0;
                ++next_dependency[frame];
                matches = count_capability_providers(release, node,
                    &artifact->capabilities_required[cap_index],
                    &target_index, &name_seen);
                (void)name_seen;
            } else {
                ++next_dependency[frame];
                matches = count_boot_abi_providers(release, node, artifact,
                                                   &target_index);
            }
            if (matches != 1u || target_index >= release->artifact_count ||
                emitted[target_index])
                continue;
            if (color[target_index] == 1u) {
                *cycle_index = target_index;
                return 1;
            }
            if (color[target_index] == 0u) {
                if (stack_count >= DRN_FWRA_MAX_ARTIFACTS) return 0;
                stack_node[stack_count] = target_index;
                next_dependency[stack_count] = 0u;
                color[target_index] = 1u;
                ++stack_count;
            }
        }
    }
    return 0;
}

drn_fwra_code_t drn_fwra_audit_release_profile(
    const drn_fwra_release_t *release,
    const drn_fwra_policy_t *policy,
    const drn_fwra_release_profile_t *profile,
    drn_fwra_release_plan_report_t *out) {
    size_t i, j, k;
    size_t indegree[DRN_FWRA_MAX_ARTIFACTS];
    uint8_t emitted[DRN_FWRA_MAX_ARTIFACTS];
    uint8_t component_unique[DRN_FWRA_MAX_ARTIFACTS];
    uint16_t capability_provider[DRN_FWRA_MAX_ARTIFACTS][DRN_FWRA_MAX_CAPABILITIES_PER_ARTIFACT];
    uint16_t boot_abi_provider[DRN_FWRA_MAX_ARTIFACTS];
    uint8_t capability_requirement_count[DRN_FWRA_MAX_ARTIFACTS];
    int graph_valid = 1;
    int duplicate_components = 0;
    drn_fwra_code_t rc;

    if (!release || !policy || !out || !profile_valid(profile))
        return DRN_FWRA_E_INVALID_ARGUMENT;
    {
        uint8_t *bytes = (uint8_t *)out;
        size_t remaining = sizeof(*out);
        while (remaining--) *bytes++ = 0u;
    }
    for (i = 0u; i < DRN_FWRA_MAX_ARTIFACTS; ++i) {
        size_t capability_index;
        boot_abi_provider[i] = (uint16_t)DRN_FWRA_MAX_ARTIFACTS;
        capability_requirement_count[i] = 0u;
        for (capability_index = 0u;
             capability_index < DRN_FWRA_MAX_CAPABILITIES_PER_ARTIFACT;
             ++capability_index)
            capability_provider[i][capability_index] = (uint16_t)DRN_FWRA_MAX_ARTIFACTS;
    }
    rc = drn_fwra_audit(release, policy, &out->audit);
    if (rc != DRN_FWRA_OK) return rc;
    if ((!release->artifacts && release->artifact_count != 0u) ||
        release->artifact_count > DRN_FWRA_MAX_ARTIFACTS)
        return DRN_FWRA_OK;

    /* Component identifiers must be unique: dependency resolution by ID must
     * never silently select the first of several installed implementations. */
    for (i = 0u; i < release->artifact_count; ++i) {
        const drn_fwra_artifact_t *artifact = &release->artifacts[i];
        const drn_fwra_component_rule_t *rule;
        size_t matches;
        component_unique[i] = 0u;
        if (str_empty(artifact->component_id)) {
            graph_valid = 0;
            continue;
        }
        matches = count_component_matches(release, artifact->component_id,
                                          (size_t *)0);
        component_unique[i] = (uint8_t)(matches == 1u);
        if (matches > 1u) {
            int prior = 0;
            for (j = 0u; j < i; ++j) {
                if (str_eq(release->artifacts[j].component_id,
                           artifact->component_id)) {
                    prior = 1;
                    break;
                }
            }
            if (!prior) {
                if (!add_profile_finding(&out->audit,
                        DRN_FWRA_F_DUPLICATE_COMPONENT, i,
                        artifact->component_id))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
            }
            duplicate_components = 1;
            graph_valid = 0;
        }
        rule = find_component_rule(profile, artifact->component_id);
        if (!rule &&
            (profile->flags & DRN_FWRA_PROFILE_F_REJECT_UNLISTED_COMPONENTS)) {
            if (!add_profile_finding(&out->audit, DRN_FWRA_F_COMPONENT_UNLISTED,
                                     i, artifact->component_id))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
        }
        if (rule) {
            if ((rule->min_version && artifact->version < rule->min_version) ||
                (rule->max_version && artifact->version > rule->max_version)) {
                if (!add_profile_finding(&out->audit,
                        DRN_FWRA_F_COMPONENT_VERSION_POLICY, i,
                        artifact->component_id))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
            }
            if (artifact->security_counter < rule->min_security_counter) {
                if (!add_profile_finding(&out->audit,
                        DRN_FWRA_F_COMPONENT_SECURITY_POLICY, i,
                        artifact->component_id))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
            }
        }
    }

    /* Required and forbidden components are evaluated against the complete
     * package, not against only the components referenced by dependencies. */
    for (i = 0u; i < profile->rule_count; ++i) {
        const drn_fwra_component_rule_t *rule = &profile->rules[i];
        size_t present = count_component_matches(release, rule->component_id,
                                                 (size_t *)0);
        if ((rule->flags & DRN_FWRA_COMPONENT_RULE_F_REQUIRED) && present == 0u) {
            if (!add_profile_finding(&out->audit, DRN_FWRA_F_COMPONENT_REQUIRED,
                                     0u, rule->component_id))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
        }
        if ((rule->flags & DRN_FWRA_COMPONENT_RULE_F_FORBIDDEN) && present != 0u) {
            if (!add_profile_finding(&out->audit, DRN_FWRA_F_COMPONENT_FORBIDDEN,
                                     0u, rule->component_id))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
        }
    }

    /* Validate dependency declarations independently of the legacy base
     * audit, whose historic resolver intentionally remains ABI-stable. */
    for (i = 0u; i < release->artifact_count; ++i) {
        const drn_fwra_artifact_t *artifact = &release->artifacts[i];
        if (artifact->dependency_count > DRN_FWRA_MAX_DEPENDENCIES_PER_ARTIFACT ||
            (artifact->dependency_count && !artifact->dependencies)) {
            graph_valid = 0;
            continue;
        }
        for (j = 0u; j < artifact->dependency_count; ++j) {
            const drn_fwra_dependency_t *dependency = &artifact->dependencies[j];
            size_t matches;
            if (str_empty(dependency->component_id)) {
                graph_valid = 0;
                continue;
            }
            if (dependency->max_version &&
                dependency->min_version > dependency->max_version) {
                if (!add_profile_finding(&out->audit,
                        DRN_FWRA_F_DEPENDENCY_INVALID_RANGE, i,
                        dependency->component_id))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
                graph_valid = 0;
            }
            for (k = 0u; k < j; ++k) {
                if (str_eq(artifact->dependencies[k].component_id,
                           dependency->component_id)) {
                    if (!add_profile_finding(&out->audit,
                            DRN_FWRA_F_DUPLICATE_DEPENDENCY, i,
                            dependency->component_id))
                        return DRN_FWRA_E_TOO_MANY_FINDINGS;
                    graph_valid = 0;
                    break;
                }
            }
            matches = count_component_matches(release, dependency->component_id,
                                              (size_t *)0);
            if (matches > 1u) {
                if (!add_profile_finding(&out->audit,
                        DRN_FWRA_F_DEPENDENCY_AMBIGUOUS, i,
                        dependency->component_id))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
                graph_valid = 0;
            } else if (matches == 0u) {
                graph_valid = 0;
            }
        }
    }

    /* Capability declarations form additional dependency edges. A required
     * capability must resolve to one unique provider (or an explicitly pinned
     * provider); there is no implicit "first provider wins" behavior. */
    for (i = 0u; i < release->artifact_count; ++i) {
        const drn_fwra_artifact_t *artifact = &release->artifacts[i];
        if (artifact->capabilities_provided_count > DRN_FWRA_MAX_CAPABILITIES_PER_ARTIFACT ||
            artifact->capabilities_required_count > DRN_FWRA_MAX_CAPABILITIES_PER_ARTIFACT ||
            (artifact->capabilities_provided_count != 0u &&
             artifact->capabilities_provided == (const drn_fwra_capability_provide_t *)0) ||
            (artifact->capabilities_required_count != 0u &&
             artifact->capabilities_required == (const drn_fwra_capability_requirement_t *)0)) {
            if (!add_profile_finding(&out->audit, DRN_FWRA_F_RESOURCE_LIMIT,
                                     i, artifact->component_id))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
            graph_valid = 0;
            continue;
        }
        for (j = 0u; j < artifact->capabilities_provided_count; ++j) {
            const drn_fwra_capability_provide_t *provided =
                &artifact->capabilities_provided[j];
            if (str_empty(provided->name)) {
                if (!add_profile_finding(&out->audit, DRN_FWRA_F_METADATA_UNVERIFIABLE,
                                         i, artifact->component_id))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
                graph_valid = 0;
                continue;
            }
            for (k = 0u; k < j; ++k) {
                if (str_eq(provided->name, artifact->capabilities_provided[k].name)) {
                    if (!add_profile_finding(&out->audit, DRN_FWRA_F_DUPLICATE_CAPABILITY,
                                             i, provided->name))
                        return DRN_FWRA_E_TOO_MANY_FINDINGS;
                    graph_valid = 0;
                    break;
                }
            }
        }
        capability_requirement_count[i] = (uint8_t)artifact->capabilities_required_count;
        if ((str_empty(artifact->bootloader_abi_id) &&
             artifact->bootloader_abi_version != 0u) ||
            (str_empty(artifact->required_bootloader_abi_id) &&
             (artifact->required_bootloader_abi_min != 0u ||
              artifact->required_bootloader_abi_max != 0u)) ||
            (!str_empty(artifact->required_bootloader_abi_id) &&
             artifact->required_bootloader_abi_max != 0u &&
             artifact->required_bootloader_abi_min > artifact->required_bootloader_abi_max)) {
            if (!add_profile_finding(&out->audit, DRN_FWRA_F_METADATA_UNVERIFIABLE,
                                     i, artifact->component_id))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
            graph_valid = 0;
        }
        if (!str_empty(artifact->required_bootloader_abi_id)) {
            size_t abi_provider = DRN_FWRA_MAX_ARTIFACTS;
            size_t abi_matches = count_boot_abi_providers(release, i, artifact,
                                                           &abi_provider);
            if (abi_matches > 1u) {
                if (!add_profile_finding(&out->audit, DRN_FWRA_F_BOOT_ABI_AMBIGUOUS,
                        i, artifact->required_bootloader_abi_id))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
                graph_valid = 0;
            } else if (abi_matches == 1u) {
                boot_abi_provider[i] = (uint16_t)abi_provider;
            }
        }
        for (j = 0u; j < artifact->capabilities_required_count; ++j) {
            const drn_fwra_capability_requirement_t *required =
                &artifact->capabilities_required[j];
            size_t provider_index = DRN_FWRA_MAX_ARTIFACTS;
            size_t matches;
            int name_seen = 0;
            if (str_empty(required->name) ||
                (required->max_version && required->min_version > required->max_version)) {
                if (!add_profile_finding(&out->audit,
                        DRN_FWRA_F_CAPABILITY_INVALID_RANGE, i, required->name))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
                graph_valid = 0;
                continue;
            }
            for (k = 0u; k < j; ++k) {
                if (str_eq(required->name, artifact->capabilities_required[k].name)) {
                    if (!add_profile_finding(&out->audit,
                            DRN_FWRA_F_DUPLICATE_CAPABILITY, i, required->name))
                        return DRN_FWRA_E_TOO_MANY_FINDINGS;
                    graph_valid = 0;
                    break;
                }
            }
            matches = count_capability_providers(release, i, required,
                                                 &provider_index, &name_seen);
            if (matches == 0u) {
                drn_fwra_finding_code_t code = name_seen ?
                    DRN_FWRA_F_CAPABILITY_VERSION : DRN_FWRA_F_CAPABILITY_MISSING;
                if (!add_profile_finding(&out->audit, code, i, required->name))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
                graph_valid = 0;
            } else if (matches > 1u) {
                if (!add_profile_finding(&out->audit,
                        DRN_FWRA_F_CAPABILITY_AMBIGUOUS, i, required->name))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
                graph_valid = 0;
            } else {
                capability_provider[i][j] = (uint16_t)provider_index;
            }
        }
    }

    for (i = 0u; i < profile->conflict_count; ++i) {
        const drn_fwra_component_conflict_t *conflict = &profile->conflicts[i];
        if (count_component_matches(release, conflict->component_id_a,
                                    (size_t *)0) != 0u &&
            count_component_matches(release, conflict->component_id_b,
                                    (size_t *)0) != 0u) {
            if (!add_profile_finding(&out->audit, DRN_FWRA_F_COMPONENT_CONFLICT,
                                     0u, conflict->component_id_a))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
        }
    }

    if (release->artifact_count == 0u) {
        out->dependency_graph_complete = 0u;
        return DRN_FWRA_OK;
    }

    /* Kahn topological sort. The first available artifact in manifest order
     * wins, making the plan deterministic without heap allocation. */
    for (i = 0u; i < release->artifact_count; ++i) {
        indegree[i] = 0u;
        emitted[i] = 0u;
    }
    if (duplicate_components) graph_valid = 0;
    for (i = 0u; i < release->artifact_count; ++i) {
        const drn_fwra_artifact_t *artifact = &release->artifacts[i];
        if (artifact->dependency_count > DRN_FWRA_MAX_DEPENDENCIES_PER_ARTIFACT ||
            (artifact->dependency_count && !artifact->dependencies))
            continue;
        for (j = 0u; j < artifact->dependency_count; ++j) {
            const drn_fwra_dependency_t *dependency = &artifact->dependencies[j];
            if (!str_empty(dependency->component_id) &&
                count_component_matches(release, dependency->component_id,
                                        (size_t *)0) == 1u)
                ++indegree[i];
        }
        for (j = 0u; j < capability_requirement_count[i]; ++j) {
            if ((size_t)capability_provider[i][j] < release->artifact_count)
                ++indegree[i];
        }
        if ((size_t)boot_abi_provider[i] < release->artifact_count)
            ++indegree[i];
    }
    for (;;) {
        size_t selected = DRN_FWRA_MAX_ARTIFACTS;
        for (i = 0u; i < release->artifact_count; ++i) {
            if (!emitted[i] && indegree[i] == 0u) {
                selected = i;
                break;
            }
        }
        if (selected == DRN_FWRA_MAX_ARTIFACTS) break;
        emitted[selected] = 1u;
        out->install_order[out->install_order_count++] = selected;
        for (i = 0u; i < release->artifact_count; ++i) {
            const drn_fwra_artifact_t *dependent = &release->artifacts[i];
            if (emitted[i] ||
                dependent->dependency_count > DRN_FWRA_MAX_DEPENDENCIES_PER_ARTIFACT ||
                (dependent->dependency_count && !dependent->dependencies))
                continue;
            for (j = 0u; j < dependent->dependency_count; ++j) {
                const drn_fwra_dependency_t *dependency = &dependent->dependencies[j];
                if (component_unique[selected] &&
                    str_eq(dependency->component_id,
                           release->artifacts[selected].component_id) &&
                    indegree[i] != 0u)
                    --indegree[i];
            }
            for (j = 0u; j < capability_requirement_count[i]; ++j) {
                if ((size_t)capability_provider[i][j] == selected && indegree[i] != 0u)
                    --indegree[i];
            }
            if ((size_t)boot_abi_provider[i] == selected && indegree[i] != 0u)
                --indegree[i];
        }
    }
    if (out->install_order_count != release->artifact_count) {
        size_t cycle_index = DRN_FWRA_MAX_ARTIFACTS;
        if (!find_dependency_cycle_node(release, emitted, &cycle_index)) {
            for (cycle_index = 0u; cycle_index < release->artifact_count;
                 ++cycle_index) {
                if (!emitted[cycle_index]) break;
            }
        }
        if (!add_profile_finding(&out->audit, DRN_FWRA_F_DEPENDENCY_CYCLE,
                                 cycle_index,
                                 release->artifacts[cycle_index].component_id))
            return DRN_FWRA_E_TOO_MANY_FINDINGS;
        graph_valid = 0;
    }
    out->dependency_graph_complete =
        (uint8_t)(graph_valid &&
                  out->install_order_count == release->artifact_count);
    return DRN_FWRA_OK;
}

const char *drn_fwra_finding_name(drn_fwra_finding_code_t c) {
    switch(c) {
    case DRN_FWRA_F_SIGNATURE_MISSING:return "SIGNATURE_MISSING";
    case DRN_FWRA_F_SIGNATURE_VERIFIER_MISSING:return "SIGNATURE_VERIFIER_MISSING";
    case DRN_FWRA_F_SIGNATURE_INVALID:return "SIGNATURE_INVALID";
    case DRN_FWRA_F_EMPTY_RELEASE:return "EMPTY_RELEASE";
    case DRN_FWRA_F_ARTIFACT_NAME_MISSING:return "ARTIFACT_NAME_MISSING";
    case DRN_FWRA_F_COMPONENT_ID_MISSING:return "COMPONENT_ID_MISSING";
    case DRN_FWRA_F_PAYLOAD_EMPTY:return "PAYLOAD_EMPTY";
    case DRN_FWRA_F_PAYLOAD_OUT_OF_RANGE:return "PAYLOAD_OUT_OF_RANGE";
    case DRN_FWRA_F_PAYLOAD_HASH_MISMATCH:return "PAYLOAD_HASH_MISMATCH";
    case DRN_FWRA_F_TARGET_MISMATCH:return "TARGET_MISMATCH";
    case DRN_FWRA_F_HARDWARE_REVISION_MISMATCH:return "HARDWARE_REVISION_MISMATCH";
    case DRN_FWRA_F_ROLLBACK_INDEX_TOO_LOW:return "ROLLBACK_INDEX_TOO_LOW";
    case DRN_FWRA_F_DUPLICATE_ARTIFACT:return "DUPLICATE_ARTIFACT";
    case DRN_FWRA_F_PAYLOAD_OVERLAP:return "PAYLOAD_OVERLAP";
    case DRN_FWRA_F_DEPENDENCY_MISSING:return "DEPENDENCY_MISSING";
    case DRN_FWRA_F_DEPENDENCY_VERSION:return "DEPENDENCY_VERSION";
    case DRN_FWRA_F_RECOVERY_MISSING:return "RECOVERY_MISSING";
    case DRN_FWRA_F_AB_SLOT_MISSING:return "AB_SLOT_MISSING";
    case DRN_FWRA_F_AB_SLOT_MISMATCH:return "AB_SLOT_MISMATCH";
    case DRN_FWRA_F_METADATA_UNVERIFIABLE:return "METADATA_UNVERIFIABLE";
    case DRN_FWRA_F_RESOURCE_LIMIT:return "RESOURCE_LIMIT";
    case DRN_FWRA_F_DUPLICATE_COMPONENT:return "DUPLICATE_COMPONENT";
    case DRN_FWRA_F_DEPENDENCY_AMBIGUOUS:return "DEPENDENCY_AMBIGUOUS";
    case DRN_FWRA_F_DEPENDENCY_INVALID_RANGE:return "DEPENDENCY_INVALID_RANGE";
    case DRN_FWRA_F_DUPLICATE_DEPENDENCY:return "DUPLICATE_DEPENDENCY";
    case DRN_FWRA_F_DEPENDENCY_CYCLE:return "DEPENDENCY_CYCLE";
    case DRN_FWRA_F_COMPONENT_REQUIRED:return "COMPONENT_REQUIRED";
    case DRN_FWRA_F_COMPONENT_FORBIDDEN:return "COMPONENT_FORBIDDEN";
    case DRN_FWRA_F_COMPONENT_VERSION_POLICY:return "COMPONENT_VERSION_POLICY";
    case DRN_FWRA_F_COMPONENT_SECURITY_POLICY:return "COMPONENT_SECURITY_POLICY";
    case DRN_FWRA_F_COMPONENT_UNLISTED:return "COMPONENT_UNLISTED";
    case DRN_FWRA_F_COMPONENT_CONFLICT:return "COMPONENT_CONFLICT";
    case DRN_FWRA_F_CAPABILITY_MISSING:return "CAPABILITY_MISSING";
    case DRN_FWRA_F_CAPABILITY_VERSION:return "CAPABILITY_VERSION";
    case DRN_FWRA_F_CAPABILITY_AMBIGUOUS:return "CAPABILITY_AMBIGUOUS";
    case DRN_FWRA_F_CAPABILITY_INVALID_RANGE:return "CAPABILITY_INVALID_RANGE";
    case DRN_FWRA_F_DUPLICATE_CAPABILITY:return "DUPLICATE_CAPABILITY";
    case DRN_FWRA_F_BOOT_ABI_AMBIGUOUS:return "BOOT_ABI_AMBIGUOUS";
    default:return "UNKNOWN";
    }
}
const char *drn_fwra_version_string(void) { return "0.19.0"; }
