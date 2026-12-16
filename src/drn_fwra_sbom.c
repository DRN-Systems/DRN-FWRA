#include "drn_fwra_sbom.h"

static int text_equal(const char *a, const char *b)
{
    size_t i = 0u;
    if (a == b) return 1;
    if (a == (const char *)0 || b == (const char *)0) return 0;
    while (a[i] != '\0' && b[i] != '\0' && a[i] == b[i]) ++i;
    return a[i] == '\0' && b[i] == '\0';
}

static int text_present(const char *s)
{
    return s != (const char *)0 && s[0] != '\0';
}

static size_t artifact_matches(const drn_fwra_release_t *release,
                               const char *component_id, size_t *index)
{
    size_t i, count = 0u, found = 0u;
    for (i = 0u; i < release->artifact_count; ++i) {
        if (text_equal(release->artifacts[i].component_id, component_id)) {
            ++count;
            found = i;
        }
    }
    if (index != (size_t *)0) *index = found;
    return count;
}

static size_t sbom_matches(const drn_fwra_sbom_t *sbom,
                           const char *component_id, size_t *index)
{
    size_t i, count = 0u, found = 0u;
    for (i = 0u; i < sbom->component_count; ++i) {
        if (text_equal(sbom->components[i].component_id, component_id)) {
            ++count;
            found = i;
        }
    }
    if (index != (size_t *)0) *index = found;
    return count;
}

static int append_finding(drn_fwra_sbom_report_t *report,
                          drn_fwra_sbom_finding_code_t code,
                          drn_fwra_severity_t severity,
                          size_t sbom_index, size_t artifact_index,
                          const char *subject)
{
    drn_fwra_sbom_finding_t *finding;
    if (report->finding_count >= DRN_FWRA_SBOM_MAX_FINDINGS) return 0;
    finding = &report->findings[report->finding_count++];
    finding->code = code;
    finding->severity = severity;
    finding->sbom_component_index = sbom_index;
    finding->artifact_index = artifact_index;
    finding->subject = subject;
    if (severity == DRN_FWRA_SEV_ERROR) ++report->error_count;
    else if (severity == DRN_FWRA_SEV_WARNING) ++report->warning_count;
    return 1;
}

static int hash_algorithm_sha256(const char *algorithm)
{
    return text_equal(algorithm, "SHA256") || text_equal(algorithm, "sha256") ||
           text_equal(algorithm, "SHA-256") || text_equal(algorithm, "sha-256");
}

static int dependency_in_artifact(const drn_fwra_artifact_t *artifact,
                                  const char *dependency_id)
{
    size_t i;
    if (artifact->dependency_count > DRN_FWRA_MAX_DEPENDENCIES_PER_ARTIFACT ||
        (artifact->dependency_count != 0u && artifact->dependencies == (const drn_fwra_dependency_t *)0))
        return -1;
    for (i = 0u; i < artifact->dependency_count; ++i)
        if (text_equal(artifact->dependencies[i].component_id, dependency_id)) return 1;
    return 0;
}

static int dependency_in_sbom(const drn_fwra_sbom_component_t *component,
                              const char *dependency_id)
{
    size_t i;
    if (component->dependency_count > DRN_FWRA_SBOM_MAX_DEPENDENCIES ||
        (component->dependency_count != 0u && component->dependencies == (const char *const *)0))
        return -1;
    for (i = 0u; i < component->dependency_count; ++i)
        if (text_equal(component->dependencies[i], dependency_id)) return 1;
    return 0;
}

drn_fwra_code_t drn_fwra_correlate_sbom(
    const drn_fwra_release_t *release,
    const drn_fwra_sbom_t *sbom,
    uint32_t flags,
    drn_fwra_sbom_report_t *report)
{
    size_t i, j;
    uint8_t *clear;
    size_t remaining;
    const uint32_t allowed_flags = DRN_FWRA_SBOM_F_REQUIRE_SHA256 |
        DRN_FWRA_SBOM_F_REQUIRE_DEPENDENCY_PARITY |
        DRN_FWRA_SBOM_F_REJECT_UNMAPPED_COMPONENTS |
        DRN_FWRA_SBOM_F_REQUIRE_ALL_RELEASE_COMPONENTS;

    if (report == (drn_fwra_sbom_report_t *)0) return DRN_FWRA_E_INVALID_ARGUMENT;
    clear = (uint8_t *)report;
    remaining = sizeof(*report);
    while (remaining != 0u) { *clear++ = 0u; --remaining; }
    if (release == (const drn_fwra_release_t *)0 ||
        sbom == (const drn_fwra_sbom_t *)0 ||
        (flags & ~allowed_flags) != 0u ||
        (sbom->source_format != DRN_FWRA_SBOM_FORMAT_NORMALIZED &&
         sbom->source_format != DRN_FWRA_SBOM_FORMAT_SPDX &&
         sbom->source_format != DRN_FWRA_SBOM_FORMAT_CYCLONEDX) ||
        release->artifact_count > DRN_FWRA_MAX_ARTIFACTS ||
        sbom->component_count > DRN_FWRA_MAX_ARTIFACTS ||
        (release->artifact_count != 0u && release->artifacts == (const drn_fwra_artifact_t *)0) ||
        (sbom->component_count != 0u && sbom->components == (const drn_fwra_sbom_component_t *)0))
        return DRN_FWRA_E_INVALID_ARGUMENT;

    report->correlation_complete = 1u;
    if (release->artifact_count == 0u || sbom->component_count == 0u) {
        report->correlation_complete = 0u;
        if (!append_finding(report, DRN_FWRA_SBOM_F_INVALID_DOCUMENT,
                DRN_FWRA_SEV_ERROR, 0u, 0u, sbom->document_id))
            return DRN_FWRA_E_TOO_MANY_FINDINGS;
    }
    for (i = 0u; i < sbom->component_count; ++i) {
        const drn_fwra_sbom_component_t *component = &sbom->components[i];
        size_t artifact_index = 0u;
        size_t matches;
        if (!text_present(component->component_id) ||
            component->dependency_count > DRN_FWRA_SBOM_MAX_DEPENDENCIES ||
            (component->dependency_count != 0u && component->dependencies == (const char *const *)0)) {
            report->correlation_complete = 0u;
            if (!append_finding(report, DRN_FWRA_SBOM_F_INVALID_DOCUMENT,
                    DRN_FWRA_SEV_ERROR, i, 0u, component->component_id))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
            continue;
        }
        for (j = 0u; j < i; ++j) {
            if (text_equal(sbom->components[j].component_id, component->component_id)) {
                report->correlation_complete = 0u;
                if (!append_finding(report, DRN_FWRA_SBOM_F_DUPLICATE_COMPONENT,
                        DRN_FWRA_SEV_ERROR, i, 0u, component->component_id))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
                break;
            }
        }
        matches = artifact_matches(release, component->component_id, &artifact_index);
        if (matches == 0u) {
            drn_fwra_severity_t severity =
                (flags & DRN_FWRA_SBOM_F_REJECT_UNMAPPED_COMPONENTS) ?
                DRN_FWRA_SEV_ERROR : DRN_FWRA_SEV_WARNING;
            if (!append_finding(report, DRN_FWRA_SBOM_F_COMPONENT_NOT_IN_RELEASE,
                    severity, i, 0u, component->component_id))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
            continue;
        }
        if (matches != 1u) {
            report->correlation_complete = 0u;
            if (!append_finding(report, DRN_FWRA_SBOM_F_DUPLICATE_COMPONENT,
                    DRN_FWRA_SEV_ERROR, i, artifact_index, component->component_id))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
            continue;
        }
        ++report->matched_components;
        if (component->version != release->artifacts[artifact_index].version) {
            if (!append_finding(report, DRN_FWRA_SBOM_F_VERSION_MISMATCH,
                    DRN_FWRA_SEV_ERROR, i, artifact_index, component->component_id))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
        }
        if (!text_present(component->hash_algorithm) || component->hash == (const uint8_t *)0 ||
            component->hash_size == 0u) {
            drn_fwra_severity_t severity =
                (flags & DRN_FWRA_SBOM_F_REQUIRE_SHA256) ? DRN_FWRA_SEV_ERROR : DRN_FWRA_SEV_WARNING;
            if (!append_finding(report, DRN_FWRA_SBOM_F_HASH_MISSING,
                    severity, i, artifact_index, component->component_id))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
        } else if (!hash_algorithm_sha256(component->hash_algorithm) ||
                   component->hash_size != DRN_FWRA_SHA256_SIZE) {
            if (!append_finding(report, DRN_FWRA_SBOM_F_HASH_UNSUPPORTED,
                    DRN_FWRA_SEV_ERROR, i, artifact_index, component->hash_algorithm))
                return DRN_FWRA_E_TOO_MANY_FINDINGS;
        } else {
            size_t k;
            uint8_t difference = 0u;
            for (k = 0u; k < DRN_FWRA_SHA256_SIZE; ++k)
                difference |= (uint8_t)(component->hash[k] ^
                    release->artifacts[artifact_index].expected_sha256[k]);
            if (difference != 0u) {
                if (!append_finding(report, DRN_FWRA_SBOM_F_HASH_MISMATCH,
                        DRN_FWRA_SEV_ERROR, i, artifact_index, component->component_id))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
            } else ++report->verified_hashes;
        }

        for (j = 0u; j < component->dependency_count; ++j) {
            int exists;
            size_t prior;
            for (prior = 0u; prior < j; ++prior) {
                if (text_equal(component->dependencies[prior], component->dependencies[j])) {
                    report->correlation_complete = 0u;
                    if (!append_finding(report, DRN_FWRA_SBOM_F_INVALID_DOCUMENT,
                            DRN_FWRA_SEV_ERROR, i, artifact_index, component->dependencies[j]))
                        return DRN_FWRA_E_TOO_MANY_FINDINGS;
                }
            }
            ++report->checked_dependencies;
            if (!text_present(component->dependencies[j])) {
                report->correlation_complete = 0u;
                if (!append_finding(report, DRN_FWRA_SBOM_F_INVALID_DOCUMENT,
                        DRN_FWRA_SEV_ERROR, i, artifact_index, component->component_id))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
                continue;
            }
            exists = dependency_in_artifact(&release->artifacts[artifact_index],
                                            component->dependencies[j]);
            if (exists < 0) {
                report->correlation_complete = 0u;
                if (!append_finding(report, DRN_FWRA_SBOM_F_INVALID_DOCUMENT,
                        DRN_FWRA_SEV_ERROR, i, artifact_index, component->component_id))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
            } else if (exists == 0 && (flags & DRN_FWRA_SBOM_F_REQUIRE_DEPENDENCY_PARITY)) {
                if (!append_finding(report, DRN_FWRA_SBOM_F_DEPENDENCY_MISMATCH,
                        DRN_FWRA_SEV_ERROR, i, artifact_index, component->dependencies[j]))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
            }
        }
        if (flags & DRN_FWRA_SBOM_F_REQUIRE_DEPENDENCY_PARITY) {
            const drn_fwra_artifact_t *artifact = &release->artifacts[artifact_index];
            size_t k;
            if (artifact->dependency_count > DRN_FWRA_MAX_DEPENDENCIES_PER_ARTIFACT ||
                (artifact->dependency_count != 0u && artifact->dependencies == (const drn_fwra_dependency_t *)0)) {
                report->correlation_complete = 0u;
                if (!append_finding(report, DRN_FWRA_SBOM_F_INVALID_DOCUMENT,
                        DRN_FWRA_SEV_ERROR, i, artifact_index, component->component_id))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
            } else for (k = 0u; k < artifact->dependency_count; ++k) {
                int exists;
                if (!text_present(artifact->dependencies[k].component_id)) {
                    report->correlation_complete = 0u;
                    if (!append_finding(report, DRN_FWRA_SBOM_F_INVALID_DOCUMENT,
                            DRN_FWRA_SEV_ERROR, i, artifact_index, component->component_id))
                        return DRN_FWRA_E_TOO_MANY_FINDINGS;
                    continue;
                }
                exists = dependency_in_sbom(component, artifact->dependencies[k].component_id);
                if (exists == 0) {
                    if (!append_finding(report, DRN_FWRA_SBOM_F_DEPENDENCY_MISMATCH,
                            DRN_FWRA_SEV_ERROR, i, artifact_index,
                            artifact->dependencies[k].component_id))
                        return DRN_FWRA_E_TOO_MANY_FINDINGS;
                }
            }
        }
    }

    if (flags & DRN_FWRA_SBOM_F_REQUIRE_ALL_RELEASE_COMPONENTS) {
        for (i = 0u; i < release->artifact_count; ++i) {
            if (!text_present(release->artifacts[i].component_id)) {
                report->correlation_complete = 0u;
                if (!append_finding(report, DRN_FWRA_SBOM_F_INVALID_DOCUMENT,
                        DRN_FWRA_SEV_ERROR, 0u, i, (const char *)0))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
            } else if (sbom_matches(sbom, release->artifacts[i].component_id, (size_t *)0) == 0u) {
                if (!append_finding(report, DRN_FWRA_SBOM_F_COMPONENT_NOT_IN_SBOM,
                        DRN_FWRA_SEV_ERROR, 0u, i, release->artifacts[i].component_id))
                    return DRN_FWRA_E_TOO_MANY_FINDINGS;
            }
        }
    }
    report->consistent = (uint8_t)(report->correlation_complete != 0u && report->error_count == 0u);
    return DRN_FWRA_OK;
}
