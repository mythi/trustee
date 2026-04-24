// Copyright (c) 2026 Confidential Containers Project Authors
//
// SPDX-License-Identifier: Apache-2.0

//! TCB evaluation: matches the platform, TDX Module and QE against their TCB
//! levels and converges their statuses into the single `tcb_status` claim.
//! For a TD Report 1.5, both the TCB the TD was launched at and its current
//! TCB are evaluated, for the TD relaunch check.

use crate::intel_dcap::collateral_service::{
    HexBytes, TcbInfo, TcbLevel, TcbStatus, TdxModuleIdentity,
};
use crate::intel_dcap::verify::AppraisalError;
use jiff::Timestamp;
use std::collections::BTreeSet;

/// The outcome of one TCB evaluation: the matched TCB levels' statuses
/// converged, the earliest of their dates and their advisory IDs.
#[derive(Clone, Debug)]
pub struct TcbEvaluation<'e> {
    pub tcb_status: TcbStatus,
    /// The earliest of the matched platform, TDX Module and QE TCB levels'
    /// dates.
    pub tcb_date: Timestamp,
    /// Advisory IDs from the matched platform, TDX Module and QE TCB levels,
    /// deduplicated and sorted.
    pub advisory_ids: BTreeSet<&'e str>,
}

/// Evaluates the TCB of an SGX enclave or a TD: the first
/// TCB Info level the PCK certificate's SVNs (and for TDX, `tee_tcb_svn`)
/// satisfy, the TDX Module Identity level for TDX Module version
/// `tee_tcb_svn[1]` if that's non-zero, and the QE Identity level
/// `qe_tcb_level`, converged with [`converge`].
pub(crate) fn evaluate<'e>(
    tcb_info: &'e TcbInfo<'e>,
    qe_tcb_level: &'e TcbLevel<'e>,
    pck_cpu_svns: &[u8],
    pck_cpu_pcesvn: u16,
    tee_tcb_svn: Option<&[u8; 16]>,
) -> Result<TcbEvaluation<'e>, AppraisalError> {
    let platform = find_matching_tcb_level(
        &tcb_info.tcb_levels,
        pck_cpu_svns,
        pck_cpu_pcesvn,
        tee_tcb_svn.map(|svn| &svn[..]),
    )
    .ok_or(AppraisalError::TcbNotSupported(
        "no matching TCB Info level found for PCK certificate/quote TCB SVNs",
    ))?;

    let tdx_module = match tee_tcb_svn {
        Some(svn) if svn[1] > 0 => {
            let identity = find_tdx_module_identity(tcb_info, svn[1]).ok_or(
                AppraisalError::TcbNotSupported(
                    "no matching TDX Module Identity found for quote's TEE TCB SVN",
                ),
            )?;
            let level = find_tcb_level_by_isvsvn(&identity.tcb_levels, svn[0].into()).ok_or(
                AppraisalError::TcbNotSupported(
                    "no matching TDX Module Identity TCB level found for quote's TEE TCB SVN",
                ),
            )?;
            if !is_identity_status(level.tcb_status) {
                return Err(AppraisalError::TcbNotSupported(
                    "TDX Module Identity TCB level has a status other than UpToDate, OutOfDate or Revoked",
                ));
            }
            Some(level)
        }
        _ => None,
    };

    let components = || tdx_module.into_iter().chain([qe_tcb_level]);
    Ok(TcbEvaluation {
        tcb_status: converge(platform.tcb_status, components().map(|l| l.tcb_status)),
        tcb_date: components()
            .map(|l| l.tcb_date)
            .fold(platform.tcb_date, Timestamp::min),
        advisory_ids: [platform]
            .into_iter()
            .chain(components())
            .flat_map(|l| l.advisory_ids.iter().flatten())
            .copied()
            .collect(),
    })
}

/// `true` for the statuses Intel defines for QE Identity and TDX Module
/// Identity TCB levels.
pub(crate) fn is_identity_status(status: TcbStatus) -> bool {
    matches!(
        status,
        TcbStatus::UpToDate | TcbStatus::OutOfDate | TcbStatus::Revoked
    )
}

/// Converges the platform TCB level's status with the TDX Module and QE TCB
/// levels' statuses: any `Revoked` component
/// revokes, and any `OutOfDate` one makes an otherwise up-to-date platform
/// `OutOfDate` (or `OutOfDateConfigurationNeeded` if it needs
/// configuration).
fn converge(platform: TcbStatus, components: impl Iterator<Item = TcbStatus>) -> TcbStatus {
    let (mut out_of_date, mut revoked) = (false, false);
    for status in components {
        out_of_date |= status == TcbStatus::OutOfDate;
        revoked |= status == TcbStatus::Revoked;
    }
    if revoked {
        return TcbStatus::Revoked;
    }
    if !out_of_date {
        return platform;
    }
    match platform {
        TcbStatus::UpToDate | TcbStatus::SWHardeningNeeded => TcbStatus::OutOfDate,
        TcbStatus::ConfigurationNeeded | TcbStatus::ConfigurationAndSWHardeningNeeded => {
            TcbStatus::OutOfDateConfigurationNeeded
        }
        other => other,
    }
}

fn is_configuration_needed(status: TcbStatus) -> bool {
    matches!(
        status,
        TcbStatus::ConfigurationNeeded
            | TcbStatus::OutOfDateConfigurationNeeded
            | TcbStatus::ConfigurationAndSWHardeningNeeded
            | TcbStatus::TdRelaunchAdvisedConfigurationNeeded
    )
}

/// TD relaunch check: for a TD
/// Report 1.5, whose TEE TCB SVN2 is the TCB after TD-preserving updates,
/// advises relaunching the TD if the TCB it was launched at is `OutOfDate`
/// but its current one would be up to date.
pub(crate) fn check_for_relaunch(launch: TcbStatus, current: TcbStatus) -> TcbStatus {
    let launch_out_of_date = matches!(
        launch,
        TcbStatus::OutOfDate | TcbStatus::OutOfDateConfigurationNeeded
    );
    let current_up_to_date = matches!(
        current,
        TcbStatus::UpToDate
            | TcbStatus::SWHardeningNeeded
            | TcbStatus::ConfigurationNeeded
            | TcbStatus::ConfigurationAndSWHardeningNeeded
    );
    if !(launch_out_of_date && current_up_to_date) {
        return launch;
    }
    if is_configuration_needed(launch) || is_configuration_needed(current) {
        TcbStatus::TdRelaunchAdvisedConfigurationNeeded
    } else {
        TcbStatus::TdRelaunchAdvised
    }
}

/// Finds the first TCB Info level satisfied by the PCK certificate/quote TCB SVNs.
fn find_matching_tcb_level<'a>(
    tcb_levels: &'a [TcbLevel<'a>],
    pck_cpu_svns: &[u8],
    pck_cpu_pcesvn: u16,
    td_svns: Option<&[u8]>,
) -> Option<&'a TcbLevel<'a>> {
    tcb_levels
        .iter()
        .find(|lvl| tcb_level_matches(lvl, pck_cpu_svns, pck_cpu_pcesvn, td_svns))
}

/// Finds the first level in a sorted TCB levels collection (QE Identity or
/// TDX Module Identity) whose `isvsvn` requirement `actual_isvsvn` satisfies.
pub(crate) fn find_tcb_level_by_isvsvn<'a>(
    levels: &'a [TcbLevel<'a>],
    actual_isvsvn: u16,
) -> Option<&'a TcbLevel<'a>> {
    levels
        .iter()
        .find(|level| level.tcb.isvsvn.unwrap_or(u8::MAX) as u16 <= actual_isvsvn)
}

/// `true` if `id` is the TDX Module Identity id for TDX Module `version`:
/// `"TDX_"` followed by the version as two hex digits, compared
/// case-insensitively.
fn is_tdx_module_id(id: &str, version: u8) -> bool {
    let Some((prefix, hex)) = id.split_at_checked(4) else {
        return false;
    };
    // `from_str_radix` alone would also accept a sign, e.g. "+F".
    prefix.eq_ignore_ascii_case("TDX_")
        && hex.len() == 2
        && hex.bytes().all(|c| c.is_ascii_hexdigit())
        && u8::from_str_radix(hex, 16) == Ok(version)
}

/// Looks up the TDX Module Identity for TDX Module `version`
/// (`teeTcbSvn[1]`).
pub(crate) fn find_tdx_module_identity<'a>(
    tcb_info: &'a TcbInfo<'a>,
    version: u8,
) -> Option<&'a TdxModuleIdentity<'a>> {
    tcb_info
        .tdx_module_identities
        .as_ref()?
        .iter()
        .find(|i| is_tdx_module_id(i.id, version))
}

/// The expected SEAM module `(mrsigner, attributes)`: the matched TDX Module
/// Identity's own fields once TEE TCB SVN[1] tracks the module separately,
/// otherwise the platform-wide `tcb_info.tdxModule` baseline.
///
/// `attributesMask` isn't returned: SEAMATTRIBUTES must be all-zero and equal
/// to `attributes`, with no masking.
pub(crate) fn expected_seam_identity<'a>(
    tcb_info: &'a TcbInfo<'a>,
    tdx_module_identity: Option<&'a TdxModuleIdentity<'a>>,
) -> Option<(&'a [u8], &'a HexBytes<8>)> {
    Some(match tdx_module_identity {
        Some(identity) => (identity.mrsigner.as_slice(), &identity.attributes),
        None => {
            let tdx_module = tcb_info.tdx_module.as_ref()?;
            (tdx_module.mrsigner.as_slice(), &tdx_module.attributes)
        }
    })
}

/// `true` if `ref_tcb` is satisfied by the given SVNs — Intel's TCB level
/// comparison: all SGX TCB Comp SVNs and PCESVN from
/// the PCK certificate must be `>=` the reference level's, and, for TDX
/// quotes, the TD Report's TEE TCB SVNs must be too.
fn tcb_level_matches(
    ref_tcb: &TcbLevel,
    pck_cpu_svns: &[u8],
    pck_cpu_pcesvn: u16,
    td_svns: Option<&[u8]>,
) -> bool {
    // Step 3.a: All SGX TCB Comp SVNs from the PCK certificate must be >= corresponding
    // values in sgxtcbcomponents of the TCB Level (element-wise, not lexicographic).
    let sgx_ok = ref_tcb.tcb.sgxtcbcomponents.as_ref().is_some_and(|r| {
        pck_cpu_svns.len() == r.0.len()
            && pck_cpu_svns
                .iter()
                .zip(r.0.iter())
                .all(|(cert, reference)| cert >= &reference.svn)
    });
    if !sgx_ok {
        return false;
    }

    // Step 3.b: PCESVN from PCK certificate must be >= the value in TCB Level.
    if pck_cpu_pcesvn < ref_tcb.tcb.pcesvn.unwrap_or(0) {
        return false;
    }

    // Step 3.c (TDX only): TEE TCB SVNs from the TD Report must be >= corresponding
    // values in tdxtcbcomponents of the TCB Level (element-wise).
    // Use indices 0..15 when TEE TCB SVN[1] == 0, or 2..15 otherwise.
    let Some(tds) = td_svns else {
        return true; // SGX: no TEE TCB SVN to check
    };

    ref_tcb.tcb.tdxtcbcomponents.as_ref().is_some_and(|r| {
        let idx = if tds[1] == 0 { 0 } else { 2 };
        tds[idx..]
            .iter()
            .zip(r[idx..].iter())
            .all(|(td, reference)| td >= &reference.svn)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use TcbStatus::*;
    use rstest::rstest;

    #[rstest]
    // No OutOfDate/Revoked component: the platform status stands.
    #[case(UpToDate, &[UpToDate, UpToDate], UpToDate)]
    #[case(ConfigurationNeeded, &[UpToDate], ConfigurationNeeded)]
    #[case(OutOfDate, &[], OutOfDate)]
    // An OutOfDate component: up-to-date-ish platforms become OutOfDate...
    #[case(UpToDate, &[OutOfDate], OutOfDate)]
    #[case(SWHardeningNeeded, &[UpToDate, OutOfDate], OutOfDate)]
    // ...or OutOfDateConfigurationNeeded, if they need configuration.
    #[case(ConfigurationNeeded, &[OutOfDate], OutOfDateConfigurationNeeded)]
    #[case(
        ConfigurationAndSWHardeningNeeded,
        &[OutOfDate],
        OutOfDateConfigurationNeeded
    )]
    // Already worse platform statuses stand.
    #[case(OutOfDateConfigurationNeeded, &[OutOfDate], OutOfDateConfigurationNeeded)]
    #[case(Revoked, &[OutOfDate], Revoked)]
    // A Revoked component always revokes.
    #[case(UpToDate, &[OutOfDate, Revoked], Revoked)]
    #[case(ConfigurationNeeded, &[Revoked], Revoked)]
    fn converge_downgrades_platform_status(
        #[case] platform: TcbStatus,
        #[case] components: &[TcbStatus],
        #[case] expected: TcbStatus,
    ) {
        assert_eq!(converge(platform, components.iter().copied()), expected);
    }

    #[rstest]
    // Launched OutOfDate, currently up to date: relaunch advised.
    #[case(OutOfDate, UpToDate, TdRelaunchAdvised)]
    #[case(OutOfDate, SWHardeningNeeded, TdRelaunchAdvised)]
    // ...needing configuration if either the launch or current TCB does.
    #[case(
        OutOfDateConfigurationNeeded,
        UpToDate,
        TdRelaunchAdvisedConfigurationNeeded
    )]
    #[case(OutOfDate, ConfigurationNeeded, TdRelaunchAdvisedConfigurationNeeded)]
    #[case(
        OutOfDate,
        ConfigurationAndSWHardeningNeeded,
        TdRelaunchAdvisedConfigurationNeeded
    )]
    // Current TCB not up to date: the launch status stands.
    #[case(OutOfDate, OutOfDate, OutOfDate)]
    #[case(OutOfDate, OutOfDateConfigurationNeeded, OutOfDate)]
    #[case(OutOfDate, Revoked, OutOfDate)]
    // Launch TCB not OutOfDate: nothing to advise.
    #[case(UpToDate, UpToDate, UpToDate)]
    #[case(ConfigurationNeeded, UpToDate, ConfigurationNeeded)]
    #[case(Revoked, UpToDate, Revoked)]
    fn relaunch_advised_only_from_out_of_date_launch(
        #[case] launch: TcbStatus,
        #[case] current: TcbStatus,
        #[case] expected: TcbStatus,
    ) {
        assert_eq!(check_for_relaunch(launch, current), expected);
    }

    #[rstest]
    #[case("TDX_01", 0x01, true)]
    #[case("TDX_AB", 0xab, true)]
    #[case("TDX_ab", 0xab, true)] // compared case-insensitively
    #[case("tdx_01", 0x01, true)]
    #[case("TDX_1", 0x01, false)]
    #[case("TDX_001", 0x01, false)]
    #[case("TDX_02", 0x01, false)]
    #[case("SGX_01", 0x01, false)]
    #[case("TDX_+1", 0x01, false)] // from_str_radix alone would accept a sign
    #[case("TDX_", 0x00, false)]
    #[case("TDX_é", 0x00, false)]
    #[case("TDXé_01", 0x01, false)] // byte 4 isn't a char boundary
    fn tdx_module_id_matches(#[case] id: &str, #[case] version: u8, #[case] matches: bool) {
        assert_eq!(is_tdx_module_id(id, version), matches);
        assert_eq!(id.to_uppercase() == format!("TDX_{version:02X}"), matches);
    }

    use crate::intel_dcap::collateral_service::{Tcb, TcbComponent, TcbComponentList};

    fn make_tcb_components(svns: &[u8; 16]) -> TcbComponentList {
        TcbComponentList(std::array::from_fn(|i| TcbComponent { svn: svns[i] }))
    }

    fn make_tcb_level(
        sgx_svns: Option<[u8; 16]>,
        pcesvn: Option<u16>,
        tdx_svns: Option<[u8; 16]>,
    ) -> TcbLevel<'static> {
        TcbLevel {
            tcb: Tcb {
                sgxtcbcomponents: sgx_svns.map(|s| make_tcb_components(&s)),
                pcesvn,
                tdxtcbcomponents: tdx_svns.map(|s| make_tcb_components(&s)),
                isvsvn: None,
            },
            tcb_date: jiff::Timestamp::now(),
            tcb_status: TcbStatus::UpToDate,
            advisory_ids: None,
        }
    }

    // Helper to build SGX-only cert SVNs: all `val` except optionally one override at `idx`
    fn sgx_cert(val: u8, idx: Option<(usize, u8)>) -> [u8; 16] {
        let mut svns = [val; 16];
        if let Some((i, v)) = idx {
            svns[i] = v;
        }
        svns
    }

    // Helper to build TEE TCB SVNs: all `val`, with td_svns[1] = tee_svn1
    fn td_cert(val: u8, tee_svn1: u8, idx: Option<(usize, u8)>) -> [u8; 16] {
        let mut svns = [val; 16];
        svns[1] = tee_svn1;
        if let Some((i, v)) = idx {
            svns[i] = v;
        }
        svns
    }

    #[rstest]
    // SGX SVN checks
    #[case("equal", sgx_cert(4, None), 0, None,  Some([4u8; 16]), Some(0), None,  true)]
    #[case("higher", sgx_cert(5, None), 0, None, Some([4u8; 16]), Some(0), None,  true)]
    #[case("one lower", sgx_cert(4, Some((7, 3))), 0, None, Some([4u8; 16]), Some(0), None, false)]
    // Lexicographic trap: [5,0,...] > [4,255,...] lexicographically, fails element-wise
    #[case("lexico trap", sgx_cert(0, Some((0, 5))), 0, None, Some({let mut r=[0u8;16]; r[0]=4; r[1]=255; r}), Some(0), None, false)]
    // PCESVN checks
    #[case("pcesvn equal", sgx_cert(4, None), 10, None, Some([4u8; 16]), Some(10), None, true)]
    #[case("pcesvn too low", sgx_cert(4, None), 9, None, Some([4u8; 16]), Some(10), None, false)]
    // No sgxtcbcomponents in reference
    #[case("no sgx comps", [0u8; 16], 0, None, None, Some(0), None, false)]
    // TDX: tee_svn1 != 0 → skip indices 0 and 1, compare 2..15
    #[case("tdx equal", sgx_cert(4, None), 0, Some([3u8; 16]), Some([4u8; 16]), Some(0), Some([3u8; 16]), true)]
    #[case("tdx one lower", sgx_cert(4, None), 0, Some({let mut s=[3u8;16]; s[5]=2; s}), Some([4u8; 16]), Some(0), Some([3u8; 16]), false)]
    // TDX: tee_svn1 == 0, compare all 16 indices including 0 and 1
    #[case("tdx skip 0-1", sgx_cert(4, None), 0, Some(td_cert(3, 1, None)), Some([4u8; 16]), Some(0), Some({let mut r=[3u8;16]; r[0]=255; r[1]=255; r}), true)]
    // TDX: missing tdxtcbcomponents in reference
    #[case("tdx no comps", sgx_cert(4, None), 0, Some(td_cert(3, 0, None)), Some([4u8; 16]), Some(0), None, false)]
    fn test_tcb_level_matches(
        #[case] _desc: &str,
        #[case] cert_svns: [u8; 16],
        #[case] cert_pcesvn: u16,
        #[case] td_svns: Option<[u8; 16]>,
        #[case] ref_sgx: Option<[u8; 16]>,
        #[case] ref_pcesvn: Option<u16>,
        #[case] ref_tdx: Option<[u8; 16]>,
        #[case] expected: bool,
    ) {
        let lvl = make_tcb_level(ref_sgx, ref_pcesvn, ref_tdx);
        assert_eq!(
            tcb_level_matches(
                &lvl,
                &cert_svns,
                cert_pcesvn,
                td_svns.as_ref().map(|s| s.as_slice())
            ),
            expected,
            "case: {_desc}"
        );
    }
}
