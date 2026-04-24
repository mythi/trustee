// Copyright (c) 2026 Confidential Containers Project Authors
//
// SPDX-License-Identifier: Apache-2.0

#[cfg(feature = "ring")]
use crate::intel_dcap::crypto;
use anyhow::{Context, Result, anyhow, bail};
use core::fmt;
use scroll::Pread;
use std::mem::size_of;

/// att_key_type value for ECDSA-256-with-P-256 curve (SGX spec Table 4, value 2).
const ATT_KEY_TYPE_ECDSA_P256: u16 = 2;

/// tee_type value for SGX (quote v3).
const TEE_TYPE_SGX: u32 = 0x00000000;

/// tee_type value for TDX (quote v4 and v5).
const TEE_TYPE_TDX: u32 = 0x00000081;

/// The quote header, layout-compatible across SGX (v3) and TDX (v4, v5).
///
/// SGX v3 quotes use the `tee_type` field as `att_key_data_0` (always 0)
/// and `reserved` encodes `qe_svn[2] || pce_svn[2]`.
#[repr(C)]
#[derive(Debug, Pread)]
pub(crate) struct QuoteHeader {
    ///< 0:  The version this quote structure.
    pub(crate) version: [u8; 2],
    ///< 2:  Describes the type of signature in the signature_data[] field.
    pub(crate) att_key_type: [u8; 2],
    ///< 4:  Type of Trusted Execution Environment.
    ///      0x00000000: SGX, 0x00000081: TDX
    pub(crate) tee_type: [u8; 4],
    ///< 8:  Reserved. (SGX v3: qe_svn[2] || pce_svn[2])
    pub(crate) reserved: [u8; 4],
    ///< 12: Unique identifier of QE Vendor.
    pub(crate) vendor_id: [u8; 16],
    ///< 28: Custom attestation key owner data.
    pub(crate) user_data: [u8; 20],
}

impl fmt::Display for QuoteHeader {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "Quote Header:
\tversion:\t{}
\tatt_key_type:\t{}
\ttee_type:\t{}
\treserved:\t{}
\tvendor_id:\t{}
\tuser_data:\t{}\n",
            hex::encode(self.version),
            hex::encode(self.att_key_type),
            hex::encode(self.tee_type),
            hex::encode(self.reserved),
            hex::encode(self.vendor_id),
            hex::encode(self.user_data)
        )
    }
}

#[repr(C)]
#[derive(Debug, Pread)]
pub(crate) struct QuoteSignature {
    pub(crate) sig_r: [u8; 32],
    pub(crate) sig_s: [u8; 32],
    pub(crate) pkey_x_coord: [u8; 32],
    pub(crate) pkey_y_coord: [u8; 32],
}

#[repr(C)]
#[derive(Debug, Pread)]
pub(crate) struct QeReport {
    pub(crate) report: [u8; std::mem::size_of::<SgxReportBody>()],
    pub(crate) sig_r: [u8; 32],
    pub(crate) sig_s: [u8; 32],
}

#[repr(C)]
#[derive(Debug)]
pub(crate) struct QeCertificationData<'a> {
    pub(crate) qe_report: QeReport,
    pub(crate) qe_authentication: &'a [u8],
    pub(crate) certificates: &'a [u8],
}

#[repr(C)]
#[derive(Debug)]
pub(crate) struct QuoteCertificationData<'a> {
    pub(crate) quote_signature: QuoteSignature,
    pub(crate) qe_certification_data: QeCertificationData<'a>,
}

/// SGX report body (SGX ECDSA quote v3, tee_type = 0x00000000)
#[repr(C)]
#[derive(Debug, Pread)]
pub(crate) struct SgxReportBody {
    /// (  0) Security Version of the CPU
    pub(crate) cpu_svn: [u8; 16],
    /// ( 16) Which fields defined in SSA.MISC
    pub(crate) misc_select: [u8; 4],
    /// ( 20)
    pub(crate) reserved1: [u8; 12],
    /// ( 32) ISV assigned Extended Product ID
    pub(crate) isv_ext_prod_id: [u8; 16],
    /// ( 48) attributes: flags and extended feature request mask (xfrm)
    pub(crate) attributes_flags: [u8; 8],
    pub(crate) attributes_xfrm: [u8; 8],
    /// ( 64) ENCLAVE measurement
    pub(crate) mr_enclave: [u8; 32],
    /// ( 96)
    pub(crate) reserved2: [u8; 32],
    /// (128) SIGNER measurement
    pub(crate) mr_signer: [u8; 32],
    /// (160)
    pub(crate) reserved3: [u8; 32],
    /// (192) CONFIGID
    pub(crate) config_id: [u8; 64],
    /// (256) Product ID of the Enclave
    pub(crate) isv_prod_id: [u8; 2],
    /// (258) Security Version of the Enclave
    pub(crate) isv_svn: [u8; 2],
    /// (260) CONFIGSVN
    pub(crate) config_svn: [u8; 2],
    /// (262)
    pub(crate) reserved4: [u8; 42],
    /// (304) ISV assigned Family ID
    pub(crate) isv_family_id: [u8; 16],
    /// (320) Data provided by the user
    pub(crate) report_data: [u8; 64],
}

impl fmt::Display for SgxReportBody {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "SGX Report Body:
\tcpu_svn:\t{}
\tmisc_select:\t{}
\treserved1:\t{}
\tisv_ext_prod_id:\t{}
\tattributes.flags:\t{}
\tattributes.xfrm:\t{}
\tmr_enclave:\t{}
\treserved2:\t{}
\tmr_signer:\t{}
\treserved3:\t{}
\tconfig_id:\t{}
\tisv_prod_id:\t{}
\tisv_svn:\t{}
\tconfig_svn:\t{}
\treserved4:\t{}
\tisv_family_id:\t{}
\treport_data:\t{}\n",
            hex::encode(self.cpu_svn),
            hex::encode(self.misc_select),
            hex::encode(self.reserved1),
            hex::encode(self.isv_ext_prod_id),
            hex::encode(self.attributes_flags),
            hex::encode(self.attributes_xfrm),
            hex::encode(self.mr_enclave),
            hex::encode(self.reserved2),
            hex::encode(self.mr_signer),
            hex::encode(self.reserved3),
            hex::encode(self.config_id),
            hex::encode(self.isv_prod_id),
            hex::encode(self.isv_svn),
            hex::encode(self.config_svn),
            hex::encode(self.reserved4),
            hex::encode(self.isv_family_id),
            hex::encode(self.report_data),
        )
    }
}

/// TDX report body (TDX ECDSA quote v4, and v5 TDX 1.0, tee_type = 0x00000081)
#[repr(C)]
#[derive(Debug, Pread)]
pub(crate) struct TdxReportBody {
    ///<  0:  TEE_TCB_SVN Array
    pub(crate) tcb_svn: [u8; 16],
    ///< 16:  Measurement of the SEAM module
    pub(crate) mr_seam: [u8; 48],
    ///< 64:  Measurement of a 3rd party SEAM module's signer (SHA384 hash).
    ///       The value is 0'ed for Intel SEAM module
    pub(crate) mrsigner_seam: [u8; 48],
    ///< 112: MBZ: TDX 1.0
    pub(crate) seam_attributes: [u8; 8],
    ///< 120: TD's attributes
    pub(crate) td_attributes: [u8; 8],
    ///< 128: TD's XFAM
    pub(crate) xfam: [u8; 8],
    ///< 136: Measurement of the initial contents of the TD
    pub(crate) mr_td: [u8; 48],
    ///< 184: Software defined ID for non-owner-defined configuration on the guest TD. e.g., runtime or OS configuration
    pub(crate) mr_config_id: [u8; 48],
    ///< 232: Software defined ID for the guest TD's owner
    pub(crate) mr_owner: [u8; 48],
    ///< 280: Software defined ID for owner-defined configuration of the guest TD, e.g., specific to the workload rather than the runtime or OS
    pub(crate) mr_owner_config: [u8; 48],
    ///< 328: Array of 4(TDX1: NUM_RTMRS is 4) runtime extendable measurement registers
    pub(crate) rtmr_0: [u8; 48],
    pub(crate) rtmr_1: [u8; 48],
    pub(crate) rtmr_2: [u8; 48],
    pub(crate) rtmr_3: [u8; 48],
    ///< 520: Additional report data
    pub(crate) report_data: [u8; 64],
}

impl fmt::Display for TdxReportBody {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "TDX Report Body:
\ttcb_svn:\t{}
\tmr_seam:\t{}
\tmrsigner_seam:\t{}
\tseam_attributes:\t{}
\ttd_attributes:\t{}
\txfam:\t{}
\tmr_td:\t{}
\tmr_config_id:\t{}
\tmr_owner:\t{}
\tmr_owner_config:\t{}
\trtmr_0:\t{}
\trtmr_1:\t{}
\trtmr_2:\t{}
\trtmr_3:\t{}
\treport_data:\t{}\n",
            hex::encode(self.tcb_svn),
            hex::encode(self.mr_seam),
            hex::encode(self.mrsigner_seam),
            hex::encode(self.seam_attributes),
            hex::encode(self.td_attributes),
            hex::encode(self.xfam),
            hex::encode(self.mr_td),
            hex::encode(self.mr_config_id),
            hex::encode(self.mr_owner),
            hex::encode(self.mr_owner_config),
            hex::encode(self.rtmr_0),
            hex::encode(self.rtmr_1),
            hex::encode(self.rtmr_2),
            hex::encode(self.rtmr_3),
            hex::encode(self.report_data)
        )
    }
}

/// TDX report body for quote v5 (TDX 1.5, tee_type = 0x00000081)
#[repr(C)]
#[derive(Debug, Pread)]
pub(crate) struct TdxReportBodyV15 {
    ///<  0:  TEE_TCB_SVN Array
    pub(crate) tcb_svn: [u8; 16],
    ///< 16:  Measurement of the SEAM module
    pub(crate) mr_seam: [u8; 48],
    ///< 64:  Measurement of a 3rd party SEAM module's signer (SHA384 hash).
    ///       The value is 0'ed for Intel SEAM module
    pub(crate) mrsigner_seam: [u8; 48],
    ///< 112: MBZ: TDX 1.0
    pub(crate) seam_attributes: [u8; 8],
    ///< 120: TD's attributes
    pub(crate) td_attributes: [u8; 8],
    ///< 128: TD's XFAM
    pub(crate) xfam: [u8; 8],
    ///< 136: Measurement of the initial contents of the TD
    pub(crate) mr_td: [u8; 48],
    ///< 184: Software defined ID for non-owner-defined configuration on
    /// the guest TD. e.g., runtime or OS configuration
    pub(crate) mr_config_id: [u8; 48],
    ///< 232: Software defined ID for the guest TD's owner
    pub(crate) mr_owner: [u8; 48],
    ///< 280: Software defined ID for owner-defined configuration of the
    /// guest TD, e.g., specific to the workload rather than the runtime or OS
    pub(crate) mr_owner_config: [u8; 48],
    ///< 328: Array of 4(TDX1: NUM_RTMRS is 4) runtime extendable
    /// measurement registers
    pub(crate) rtmr_0: [u8; 48],
    pub(crate) rtmr_1: [u8; 48],
    pub(crate) rtmr_2: [u8; 48],
    pub(crate) rtmr_3: [u8; 48],
    ///< 520: Additional report data
    pub(crate) report_data: [u8; 64],
    ///< 584: Array of TEE TCB SVNs (for TD preserving).
    pub(crate) tee_tcb_svn2: [u8; 16],
    ///< 600: If is one or more bound or pre-bound service TDs, SERVTD_HASH is
    /// the SHA384 hash of the TDINFO_STRUCTs of those service TDs bound.
    /// Else, SERVTD_HASH is 0.
    pub(crate) mr_servicetd: [u8; 48],
}

impl fmt::Display for TdxReportBodyV15 {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "TDX Report Body (v1.5):
\ttcb_svn:\t{}
\tmr_seam:\t{}
\tmrsigner_seam:\t{}
\tseam_attributes:\t{}
\ttd_attributes:\t{}
\txfam:\t{}
\tmr_td:\t{}
\tmr_config_id:\t{}
\tmr_owner:\t{}
\tmr_owner_config:\t{}
\trtmr_0:\t{}
\trtmr_1:\t{}
\trtmr_2:\t{}
\trtmr_3:\t{}
\treport_data:\t{}
\ttee_tcb_svn2:\t{}
\tmr_servicetd:\t{}\n",
            hex::encode(self.tcb_svn),
            hex::encode(self.mr_seam),
            hex::encode(self.mrsigner_seam),
            hex::encode(self.seam_attributes),
            hex::encode(self.td_attributes),
            hex::encode(self.xfam),
            hex::encode(self.mr_td),
            hex::encode(self.mr_config_id),
            hex::encode(self.mr_owner),
            hex::encode(self.mr_owner_config),
            hex::encode(self.rtmr_0),
            hex::encode(self.rtmr_1),
            hex::encode(self.rtmr_2),
            hex::encode(self.rtmr_3),
            hex::encode(self.report_data),
            hex::encode(self.tee_tcb_svn2),
            hex::encode(self.mr_servicetd)
        )
    }
}

/// TDX report body for quote v5 (TDX 1.5 EX, tee_type = 0x00000081): the
/// TDX 1.5 report body, followed by the TD's VMID, ID and device
/// information, and the TCB and service TD binding it was created with.
/// See `sgx_report2_body_v1_5_ex_t` in `sgx_quote_5.h`.
#[repr(C)]
#[derive(Debug, Pread)]
pub(crate) struct TdxReportBodyV15Ex {
    ///<   0: The TDX 1.5 report body
    pub(crate) v15: TdxReportBodyV15,
    ///< 648: 0x00: unpartitioned TD or L1 VMM; 0x01 - 0x03: TD VMs 1 - 3
    pub(crate) vmid: [u8; 1],
    ///< 649: TD instance ID: regenerated on TD relaunch, preserved on TD
    /// preserving updates and migration
    pub(crate) td_id: [u8; 32],
    ///< 681: Hash of the Device Information CBOR
    pub(crate) devinfo: [u8; 48],
    ///< 729: The SERVTD_HASH the TD was created with
    pub(crate) init_server_td_hash: [u8; 48],
    ///< 777: The SERVTD_ATTR the TD was created with
    pub(crate) init_server_td_attr: [u8; 8],
    ///< 785: The TD's CPUSVN at creation
    pub(crate) init_cpu_svn: [u8; 16],
    ///< 801: The TD's TEE_TCB_SVN at creation
    pub(crate) init_tee_tcb_svn: [u8; 16],
    ///< 817: Model information of the platform `init_tee_tcb_svn` was
    /// captured on
    pub(crate) init_tee_fmspc: [u8; 12],
    ///< 829: The current SERVTD_HASH
    pub(crate) curr_server_td_hash: [u8; 48],
    ///< 877: The current SERVTD_ATTR
    pub(crate) curr_server_td_attr: [u8; 8],
}

impl fmt::Display for TdxReportBodyV15Ex {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{}TDX Report Body (v1.5 EX):
\tvmid:\t{}
\ttd_id:\t{}
\tdevinfo:\t{}
\tinit_server_td_hash:\t{}
\tinit_server_td_attr:\t{}
\tinit_cpu_svn:\t{}
\tinit_tee_tcb_svn:\t{}
\tinit_tee_fmspc:\t{}
\tcurr_server_td_hash:\t{}
\tcurr_server_td_attr:\t{}\n",
            self.v15,
            hex::encode(self.vmid),
            hex::encode(self.td_id),
            hex::encode(self.devinfo),
            hex::encode(self.init_server_td_hash),
            hex::encode(self.init_server_td_attr),
            hex::encode(self.init_cpu_svn),
            hex::encode(self.init_tee_tcb_svn),
            hex::encode(self.init_tee_fmspc),
            hex::encode(self.curr_server_td_hash),
            hex::encode(self.curr_server_td_attr)
        )
    }
}

#[repr(u16)]
#[derive(Debug)]
pub(crate) enum QuoteV5Type {
    TDX10 = 2,
    TDX15 = 3,
    TDX15EX = 4,
}

impl fmt::Display for QuoteV5Type {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            QuoteV5Type::TDX10 => writeln!(f, "Quote v5 Type: TDX 1.0"),
            QuoteV5Type::TDX15 => writeln!(f, "Quote v5 Type: TDX 1.5"),
            QuoteV5Type::TDX15EX => writeln!(f, "Quote v5 Type: TDX 1.5 EX"),
        }
    }
}

impl QuoteV5Type {
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 2 {
            bail!("parse QuoteV5 Type failed. Bytes length < 2 bytes");
        }
        let mut r#type: [u8; 2] = [0; 2];
        r#type.copy_from_slice(&bytes[0..2]);
        let r#type = u16::from_le_bytes(r#type);
        let r#type = match r#type {
            2 => QuoteV5Type::TDX10,
            3 => QuoteV5Type::TDX15,
            4 => QuoteV5Type::TDX15EX,
            others => bail!("parse QuoteV5 Type failed. {others} not defined."),
        };

        Ok(r#type)
    }
}

// A quote is parsed once and kept for as long as it's used; boxing the
// larger bodies would add a heap allocation per quote.
#[allow(clippy::large_enum_variant)]
pub(crate) enum QuoteV5Body {
    Tdx10(TdxReportBody),
    Tdx15(TdxReportBodyV15),
    Tdx15Ex(TdxReportBodyV15Ex),
}

impl fmt::Display for QuoteV5Body {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            QuoteV5Body::Tdx10(body) => write!(f, "{}", body),
            QuoteV5Body::Tdx15(body) => write!(f, "{}", body),
            QuoteV5Body::Tdx15Ex(body) => write!(f, "{}", body),
        }
    }
}

/// A parsed Intel DCAP ECDSA quote.
// See `QuoteV5Body`.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Quote<'a> {
    /// SGX Quote v3 (tee_type = 0x00000000)
    V3 {
        header: QuoteHeader,
        body: SgxReportBody,
        cert_data: QuoteCertificationData<'a>,
        /// Length of the header+body prefix that the quote's own AK
        /// signature covers, i.e. the offset at which `cert_data` starts.
        /// Set once at parse time, from the same offset used to locate
        /// `cert_data` in the raw bytes — see [`signed_data`](Quote::signed_data).
        signed_len: usize,
    },

    /// SGX Quote v4 (tee_type = 0x00000000): an SGX enclave report body with
    /// the v4 authentication data layout (QE certification data nested in
    /// certification data type 6, as in TDX quotes).
    SgxV4 {
        header: QuoteHeader,
        body: SgxReportBody,
        cert_data: QuoteCertificationData<'a>,
        signed_len: usize,
    },

    /// TD Quote v4 (tee_type = 0x00000081)
    ///
    /// Refer to: https://github.com/intel/confidential-computing.tee.dcap/blob/main/QuoteGeneration/quote_wrapper/common/inc/sgx_quote_4.h#L141
    V4 {
        header: QuoteHeader,
        body: TdxReportBody,
        cert_data: QuoteCertificationData<'a>,
        signed_len: usize,
    },

    /// TD Quote v5 (tee_type = 0x00000081)
    ///
    /// Refer to: https://github.com/intel/confidential-computing.tee.dcap/blob/main/QuoteGeneration/quote_wrapper/common/inc/sgx_quote_5.h#L106
    V5 {
        header: QuoteHeader,
        r#type: QuoteV5Type,
        body: QuoteV5Body,
        cert_data: QuoteCertificationData<'a>,
        signed_len: usize,
    },
}

impl<'a> Quote<'a> {
    /// `true` for SGX quotes (v3 and v4), `false` for TDX quotes.
    pub(crate) fn is_sgx(&self) -> bool {
        matches!(self, Quote::V3 { .. } | Quote::SgxV4 { .. })
    }

    pub(crate) fn cert_data(&self) -> &QuoteCertificationData<'a> {
        match self {
            Quote::V3 { cert_data, .. } => cert_data,
            Quote::SgxV4 { cert_data, .. } => cert_data,
            Quote::V4 { cert_data, .. } => cert_data,
            Quote::V5 { cert_data, .. } => cert_data,
        }
    }

    pub(crate) fn tee_type(&self) -> [u8; 4] {
        match self {
            Quote::V3 { header, .. } => header.tee_type,
            Quote::SgxV4 { header, .. } => header.tee_type,
            Quote::V4 { header, .. } => header.tee_type,
            Quote::V5 { header, .. } => header.tee_type,
        }
    }

    pub(crate) fn tcb_svn(&self) -> &[u8; 16] {
        match self {
            Quote::V4 { body, .. } => &body.tcb_svn,
            Quote::V5 { body, .. } => match body {
                QuoteV5Body::Tdx10(body) => &body.tcb_svn,
                QuoteV5Body::Tdx15(body) => &body.tcb_svn,
                QuoteV5Body::Tdx15Ex(body) => &body.v15.tcb_svn,
            },
            Quote::V3 { body, .. } | Quote::SgxV4 { body, .. } => &body.cpu_svn,
        }
    }

    /// The second TEE TCB SVN array, present only on TD Report v1.5 and
    /// v1.5 EX (quote v5, TDX15 and TDX15EX bodies).
    pub(crate) fn tee_tcb_svn2(&self) -> Option<&[u8; 16]> {
        match self {
            Quote::V5 {
                body: QuoteV5Body::Tdx15(body),
                ..
            } => Some(&body.tee_tcb_svn2),
            Quote::V5 {
                body: QuoteV5Body::Tdx15Ex(body),
                ..
            } => Some(&body.v15.tee_tcb_svn2),
            _ => None,
        }
    }

    /// The SEAM module signer measurement (`mrsignerSeam`), present only on TDX report bodies.
    pub(crate) fn mrsigner_seam(&self) -> Option<&[u8; 48]> {
        match self {
            Quote::V3 { .. } | Quote::SgxV4 { .. } => None,
            Quote::V4 { body, .. } => Some(&body.mrsigner_seam),
            Quote::V5 { body, .. } => match body {
                QuoteV5Body::Tdx10(body) => Some(&body.mrsigner_seam),
                QuoteV5Body::Tdx15(body) => Some(&body.mrsigner_seam),
                QuoteV5Body::Tdx15Ex(body) => Some(&body.v15.mrsigner_seam),
            },
        }
    }

    /// The SEAM module attributes (`seamAttributes`), present only on TDX report bodies.
    pub(crate) fn seam_attributes(&self) -> Option<&[u8; 8]> {
        match self {
            Quote::V3 { .. } | Quote::SgxV4 { .. } => None,
            Quote::V4 { body, .. } => Some(&body.seam_attributes),
            Quote::V5 { body, .. } => match body {
                QuoteV5Body::Tdx10(body) => Some(&body.seam_attributes),
                QuoteV5Body::Tdx15(body) => Some(&body.seam_attributes),
                QuoteV5Body::Tdx15Ex(body) => Some(&body.v15.seam_attributes),
            },
        }
    }

    pub(crate) fn signed_data<'b>(&self, quote_bin: &'b [u8]) -> Result<&'b [u8]> {
        let signed_len = match self {
            Quote::V3 { signed_len, .. } => *signed_len,
            Quote::SgxV4 { signed_len, .. } => *signed_len,
            Quote::V4 { signed_len, .. } => *signed_len,
            Quote::V5 { signed_len, .. } => *signed_len,
        };
        quote_bin
            .get(..signed_len)
            .context("quote too short for signed data")
    }

    /// Verifies the quote's own AK (attestation key) ECDSA-P256 signature
    /// over its signed bytes, against the public key embedded in the quote
    /// itself (not a certificate).
    #[cfg(feature = "ring")]
    pub(crate) fn verify_ak_signature(&self, quote_bin: &[u8]) -> Result<bool> {
        let sig = &self.cert_data().quote_signature;
        crypto::ecdsa_p256_verify(
            self.signed_data(quote_bin)?,
            &sig.sig_r,
            &sig.sig_s,
            &sig.pkey_x_coord,
            &sig.pkey_y_coord,
        )
    }

    /// `true` if the QE report's `report_data` commits to this quote's AK
    /// public key and QE authentication data:
    /// `report_data == sha256(pkey_x || pkey_y || qe_authentication) || 32×0x00`.
    #[cfg(feature = "ring")]
    pub(crate) fn verify_qe_report_data_binding(&self, report_data: &[u8; 64]) -> bool {
        let qe = self.cert_data();
        let mut expected = [0u8; 64];
        expected[..32].copy_from_slice(&crypto::sha256(&[
            &qe.quote_signature.pkey_x_coord,
            &qe.quote_signature.pkey_y_coord,
            qe.qe_certification_data.qe_authentication,
        ]));
        &expected == report_data
    }
}

impl fmt::Display for Quote<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Quote::V3 { header, body, .. } => write!(f, "SGX Quote (V3):\n{header}\n{body}\n"),
            Quote::SgxV4 { header, body, .. } => write!(f, "SGX Quote (V4):\n{header}\n{body}\n"),
            Quote::V4 { header, body, .. } => write!(f, "TDX Quote (V4):\n{header}\n{body}\n"),
            Quote::V5 {
                header,
                r#type,
                body,
                ..
            } => write!(f, "TDX Quote (V5):\n{header}\n{type}\n{body}\n"),
        }
    }
}

const QE_REPORT_CERT_DATA_TYPE: u16 = 6;
const PCK_CERT_CHAIN_CERT_DATA_TYPE: u16 = 5;

/// Parse the ECDSA signature + QE certification data that follows the quote body.
///
/// `is_sgx_v3`: SGX v3 quotes omit the cert-data-type (u16) and length (u32)
/// fields before the QeReport; TDX v4/v5 include them.
fn parse_certification_data(data: &[u8], is_sgx_v3: bool) -> Result<QuoteCertificationData<'_>> {
    let mut offset = 0;

    let quote_signature: QuoteSignature = data.gread::<QuoteSignature>(&mut offset)?;

    if !is_sgx_v3 {
        let qe_report_cert_data_type: u16 = data.gread::<u16>(&mut offset)?;

        // Expect QE Report Certification Data
        if qe_report_cert_data_type != QE_REPORT_CERT_DATA_TYPE {
            bail!(
                "expected cert data type {QE_REPORT_CERT_DATA_TYPE}, got {qe_report_cert_data_type}"
            );
        }

        // Advance past the QE Report Certification Data length field.
        _ = data.gread::<u32>(&mut offset)?;
    }

    let qe_report: QeReport = data.gread(&mut offset)?;

    let qe_auth_len: usize = data.gread::<u16>(&mut offset)? as usize;
    let qe_authentication: &[u8] = data
        .get(offset..offset + qe_auth_len)
        .ok_or_else(|| anyhow!("QE authentication data out of bounds"))?;

    offset += qe_auth_len;
    let pck_cert_chain_type: u16 = data.gread::<u16>(&mut offset)?;

    // Expect PCK Cert Chain type
    if pck_cert_chain_type != PCK_CERT_CHAIN_CERT_DATA_TYPE {
        bail!(
            "expected cert chain type {PCK_CERT_CHAIN_CERT_DATA_TYPE}, got {pck_cert_chain_type}"
        );
    }

    let cert_len: usize = data.gread::<u32>(&mut offset)? as usize;
    let certificates: &[u8] = data
        .get(offset..offset + cert_len)
        .ok_or_else(|| anyhow!("PCK certificate chain data out of bounds"))?;

    Ok(QuoteCertificationData {
        quote_signature,
        qe_certification_data: QeCertificationData {
            qe_report,
            qe_authentication,
            certificates,
        },
    })
}

/// Parse certification data whose 4-byte length prefix starts at `sig_len_off` in `quote_bin`.
fn parse_cert_data_at(
    quote_bin: &[u8],
    sig_len_off: usize,
    is_sgx_v3: bool,
) -> Result<QuoteCertificationData<'_>> {
    let sig_start = sig_len_off + std::mem::size_of::<u32>();

    let sig_len: [u8; 4] = quote_bin
        .get(sig_len_off..sig_start)
        .context("quote too short to read signature data length")?
        .try_into()
        .context("signature data length slice is not 4 bytes")?;

    let sig_len = u32::from_le_bytes(sig_len) as usize;

    let sig_data = quote_bin
        .get(sig_start..sig_start + sig_len)
        .with_context(|| {
            format!("quote too short for declared signature data length ({sig_len})")
        })?;

    parse_certification_data(sig_data, is_sgx_v3)
}

/// Parse an Intel DCAP ECDSA quote (SGX v3 or v4, TDX v4, or TDX v5).
///
/// Dispatches on (version, tee_type):
/// - (3, 0x00000000) → [`Quote::V3`] (SGX)
/// - (4, 0x00000000) → [`Quote::SgxV4`] (SGX)
/// - (4, 0x00000081) → [`Quote::V4`] (TDX 1.0)
/// - (5, 0x00000081) → [`Quote::V5`] (TDX 1.0 or 1.5)
pub(crate) fn parse_quote(quote_bin: &[u8]) -> Result<Quote<'_>> {
    let header = quote_bin
        .pread::<QuoteHeader>(0)
        .context("parse quote header failed")?;

    let version = u16::from_le_bytes(header.version);
    let tee_type = u32::from_le_bytes(header.tee_type);
    let att_key_type = u16::from_le_bytes(header.att_key_type);

    if att_key_type != ATT_KEY_TYPE_ECDSA_P256 {
        bail!(
            "unsupported att_key_type {att_key_type}, expected {ATT_KEY_TYPE_ECDSA_P256} (ECDSA-256-with-P-256)"
        );
    }

    match (version, tee_type) {
        (3, TEE_TYPE_SGX) => {
            let body = quote_bin
                .pread::<SgxReportBody>(size_of::<QuoteHeader>())
                .context("parse SGX quote body failed")?;
            let signed_len = size_of::<QuoteHeader>() + size_of::<SgxReportBody>();
            let cert_data = parse_cert_data_at(quote_bin, signed_len, true)?;
            Ok(Quote::V3 {
                header,
                body,
                cert_data,
                signed_len,
            })
        }
        (4, TEE_TYPE_SGX) => {
            let body = quote_bin
                .pread::<SgxReportBody>(size_of::<QuoteHeader>())
                .context("parse SGX quote v4 body failed")?;
            let signed_len = size_of::<QuoteHeader>() + size_of::<SgxReportBody>();
            let cert_data = parse_cert_data_at(quote_bin, signed_len, false)?;
            Ok(Quote::SgxV4 {
                header,
                body,
                cert_data,
                signed_len,
            })
        }
        (4, TEE_TYPE_TDX) => {
            let body = quote_bin
                .pread::<TdxReportBody>(size_of::<QuoteHeader>())
                .context("parse TDX quote v4 body failed")?;
            let signed_len = size_of::<QuoteHeader>() + size_of::<TdxReportBody>();
            let cert_data = parse_cert_data_at(quote_bin, signed_len, false)?;
            Ok(Quote::V4 {
                header,
                body,
                cert_data,
                signed_len,
            })
        }
        (5, TEE_TYPE_TDX) => {
            let type_offset = size_of::<QuoteHeader>();
            let size_offset = type_offset + size_of::<QuoteV5Type>();
            let offset = size_offset + size_of::<[u8; 4]>();
            let r#type = QuoteV5Type::from_bytes(
                quote_bin
                    .get(type_offset..size_offset)
                    .context("TDX quote v5 is too short for the body type")?,
            )?;
            let size: [u8; 4] = quote_bin
                .get(size_offset..offset)
                .context("TDX quote v5 is too short for the body size")?
                .try_into()?;
            let (body, body_size) = match r#type {
                QuoteV5Type::TDX10 => {
                    let body = quote_bin
                        .pread::<TdxReportBody>(offset)
                        .context("parse TDX quote v5 TDX1.0 body failed")?;
                    (QuoteV5Body::Tdx10(body), size_of::<TdxReportBody>())
                }
                QuoteV5Type::TDX15 => {
                    let body = quote_bin
                        .pread::<TdxReportBodyV15>(offset)
                        .context("parse TDX quote v5 TDX1.5 body failed")?;
                    (QuoteV5Body::Tdx15(body), size_of::<TdxReportBodyV15>())
                }
                QuoteV5Type::TDX15EX => {
                    let body = quote_bin
                        .pread::<TdxReportBodyV15Ex>(offset)
                        .context("parse TDX quote v5 TDX1.5 EX body failed")?;
                    (QuoteV5Body::Tdx15Ex(body), size_of::<TdxReportBodyV15Ex>())
                }
            };
            // The declared body size must be the size of the body for its
            // type: otherwise the quote is corrupted, or its body is in a
            // format this parser doesn't understand, and the certification
            // data would be read from the wrong offset.
            let declared_size = u32::from_le_bytes(size) as usize;
            if declared_size != body_size {
                bail!(
                    "TDX quote v5 declared body size ({declared_size}) does not match \
                     the {body_size}-byte body expected for type {type:?}"
                );
            }
            let signed_len = offset + body_size;
            let cert_data = parse_cert_data_at(quote_bin, signed_len, false)?;
            Ok(Quote::V5 {
                header,
                r#type,
                body,
                cert_data,
                signed_len,
            })
        }
        (v, t) => bail!("unsupported quote version {v} / tee_type {t:#010x}"),
    }
}

/// A TDX quote v5 with a TD Report 1.5 EX body (body type 4), built from
/// the v5 TD Report 1.5 test quote: its body is followed by an extension
/// whose bytes are their offsets in the extension (0, 1, ..., 236).
#[cfg(test)]
pub(crate) fn tdx15_ex_test_quote() -> Vec<u8> {
    let tdx15 = std::fs::read("./test_data/tdx_quote_5.dat").expect("read tdx_quote_5.dat");
    let body_offset = size_of::<QuoteHeader>() + size_of::<u16>() + size_of::<u32>();
    let body_end = body_offset + size_of::<TdxReportBodyV15>();
    let extension_len = size_of::<TdxReportBodyV15Ex>() - size_of::<TdxReportBodyV15>();

    let mut quote_bin = tdx15[..body_offset].to_vec();
    let body_size = size_of::<TdxReportBodyV15Ex>() as u32;
    quote_bin[48..50].copy_from_slice(&4u16.to_le_bytes());
    quote_bin[50..54].copy_from_slice(&body_size.to_le_bytes());
    quote_bin.extend_from_slice(&tdx15[body_offset..body_end]);
    quote_bin.extend((0..extension_len).map(|i| i as u8));
    quote_bin.extend_from_slice(&tdx15[body_end..]);
    quote_bin
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;
    use crate::intel_dcap::{
        QcnlConfig, collateral::build_quote_collateral, ecdsa_quote_verification,
        pck::parse_platform_info, pcs::Pcs,
    };
    use std::fs;

    #[rstest]
    #[case("./test_data/occlum_quote.dat", 3)]
    #[case("./test_data/tdx_quote_4.dat", 4)]
    #[case("./test_data/tdx_quote_5.dat", 5)]
    fn test_quote_version(#[case] quote_path: &str, #[case] expected_version: u16) {
        let quote_bin = fs::read(quote_path).unwrap();
        let quote = parse_quote(&quote_bin).expect("parse quote");
        let version = match &quote {
            Quote::V3 { header, .. } => u16::from_le_bytes(header.version),
            Quote::SgxV4 { header, .. } => u16::from_le_bytes(header.version),
            Quote::V4 { header, .. } => u16::from_le_bytes(header.version),
            Quote::V5 { header, .. } => u16::from_le_bytes(header.version),
        };
        assert_eq!(version, expected_version);
    }

    /// SGX quote v4: a v4 header with the SGX TEE type, an SGX report body,
    /// and the v4 authentication data layout. Built from the SGX v3 quote's
    /// body and the TDX v4 quote's authentication data.
    #[test]
    fn test_parse_sgx_quote_v4() {
        let sgx_v3 = fs::read("./test_data/occlum_quote.dat").unwrap();
        let tdx_v4 = fs::read("./test_data/tdx_quote_4.dat").unwrap();
        let header_size = size_of::<QuoteHeader>();
        let sgx_body = &sgx_v3[header_size..header_size + size_of::<SgxReportBody>()];
        let tdx_auth_data = &tdx_v4[header_size + size_of::<TdxReportBody>()..];

        let mut quote_bin = tdx_v4[..header_size].to_vec();
        quote_bin[4..8].copy_from_slice(&TEE_TYPE_SGX.to_le_bytes());
        quote_bin.extend_from_slice(sgx_body);
        quote_bin.extend_from_slice(tdx_auth_data);

        let quote = parse_quote(&quote_bin).expect("parse SGX quote v4");
        let Quote::SgxV4 { header, body, .. } = &quote else {
            panic!("expected an SGX v4 quote");
        };
        assert!(quote.is_sgx());
        assert_eq!(u16::from_le_bytes(header.version), 4);
        assert_eq!(quote.tee_type(), TEE_TYPE_SGX.to_le_bytes());
        assert_eq!(
            body.mr_enclave,
            parse_quote(&sgx_v3)
                .map(|q| match q {
                    Quote::V3 { body, .. } => body.mr_enclave,
                    _ => unreachable!(),
                })
                .unwrap()
        );
        let tdx = parse_quote(&tdx_v4).unwrap();
        assert_eq!(
            quote.cert_data().qe_certification_data.certificates,
            tdx.cert_data().qe_certification_data.certificates
        );
        assert!(!tdx.is_sgx());
    }

    /// A TD Report 1.5 EX body parses as the TDX 1.5 body followed by its
    /// extension fields, and the certification data after it is found.
    #[test]
    fn test_parse_tdx_quote_v5_tdx15_ex() {
        let tdx15_bin = fs::read("./test_data/tdx_quote_5.dat").unwrap();
        let tdx15 = parse_quote(&tdx15_bin).unwrap();
        let quote_bin = tdx15_ex_test_quote();
        let quote = parse_quote(&quote_bin).expect("parse TDX quote v5 TDX1.5 EX");

        let Quote::V5 {
            r#type: QuoteV5Type::TDX15EX,
            body: QuoteV5Body::Tdx15Ex(body),
            ..
        } = &quote
        else {
            panic!("expected a TDX 1.5 EX quote");
        };
        let Quote::V5 {
            body: QuoteV5Body::Tdx15(v15),
            ..
        } = &tdx15
        else {
            panic!("expected a TDX 1.5 quote");
        };
        assert_eq!(body.v15.mr_td, v15.mr_td);
        assert_eq!(body.v15.report_data, v15.report_data);
        assert_eq!(body.v15.mr_servicetd, v15.mr_servicetd);

        // Each extension field starts at its offset after the 1.5 body.
        assert_eq!(body.vmid, [0]);
        assert_eq!(body.td_id[0], 1);
        assert_eq!(body.devinfo[0], 33);
        assert_eq!(body.init_server_td_hash[0], 81);
        assert_eq!(body.init_server_td_attr[0], 129);
        assert_eq!(body.init_cpu_svn[0], 137);
        assert_eq!(body.init_tee_tcb_svn[0], 153);
        assert_eq!(body.init_tee_fmspc[0], 169);
        assert_eq!(body.curr_server_td_hash[0], 181);
        assert_eq!(
            body.curr_server_td_attr,
            [229, 230, 231, 232, 233, 234, 235, 236]
        );

        assert_eq!(
            quote.cert_data().qe_certification_data.certificates,
            tdx15.cert_data().qe_certification_data.certificates
        );
    }

    /// A truncated quote must be rejected with an error, never a panic.
    #[rstest]
    #[case("./test_data/occlum_quote.dat")]
    #[case("./test_data/tdx_quote_4.dat")]
    #[case("./test_data/tdx_quote_5.dat")]
    fn test_parse_truncated_quote(#[case] quote_path: &str) {
        let quote_bin = fs::read(quote_path).unwrap();
        // Every length through the header and the v5 body type and size,
        // then a cut in the middle and one byte short.
        let n = quote_bin.len();
        for len in (0..64).chain([n / 2, n - 1]) {
            assert!(parse_quote(&quote_bin[..len]).is_err(), "length {len}");
        }
    }

    #[rstest]
    #[case("./test_data/tdx_quote_4.dat")]
    #[case("./test_data/tdx_quote_5.dat")]
    fn test_parse_tdx_quote(#[case] quote_path: &str) {
        let quote_bin = fs::read(quote_path).unwrap();
        let quote = parse_quote(&quote_bin);

        assert!(quote.is_ok());
        let parsed_quote = format!("{}", quote.unwrap());

        let _ = fs::write(format!("{quote_path}.txt"), parsed_quote);
    }

    #[rstest]
    #[case("./test_data/occlum_quote.dat")]
    fn test_parse_sgx_quote(#[case] quote_path: &str) {
        let quote_bin = fs::read(quote_path).unwrap();
        let quote = parse_quote(&quote_bin);

        assert!(quote.is_ok());
        let parsed_quote = format!("{}", quote.unwrap());
        let _ = fs::write("./test_data/parse_sgx_quote_output.txt", parsed_quote);
    }

    /// Test to verify the TDX quote, both in v4 and v5 format.
    ///
    /// This unit test requires `libsgx-dcap-quote-verify-dev`.
    /// On ubuntu 24.04, run the following to install:
    /// ```shell
    /// curl -L https://download.01.org/intel-sgx/sgx_repo/ubuntu/intel-sgx-deb.key | sudo gpg --dearmor --output /usr/share/keyrings/intel-sgx.gpg && \
    /// echo 'deb [arch=amd64 signed-by=/usr/share/keyrings/intel-sgx.gpg] https://download.01.org/intel-sgx/sgx_repo/ubuntu noble main' | sudo tee /etc/apt/sources.list.d/intel-sgx.list && \
    /// sudo apt-get update && \
    /// sudo apt-get install -y libsgx-dcap-quote-verify-dev
    /// ```
    ///
    /// Collateral is fetched from the PCS URL supplied by each test case.
    ///
    /// DCAP only provides packages on x86-64, thus we only test this on x86-64 platforms.
    #[cfg(target_arch = "x86_64")]
    #[rstest]
    #[case("./test_data/tdx_quote_4.dat", QcnlConfig::default())]
    #[case("./test_data/tdx_quote_5.dat", QcnlConfig { collateral_service: "https://sgx-dcap-server.cn-beijing.aliyuncs.com/sgx/certification/v4/".into(), ..Default::default() })]
    #[ignore]
    #[tokio::test]
    async fn test_verify_tdx_quote(#[case] quote_path: &str, #[case] config: QcnlConfig) {
        let quote_bin = fs::read(quote_path).unwrap();

        let parsed_quote = parse_quote(&quote_bin).expect("parse quote");
        let platform_info =
            parse_platform_info(parsed_quote.cert_data().qe_certification_data.certificates)
                .expect("parse platform info");

        let pcs = Pcs::new(&config).expect("Pcs::new");
        let collateral = build_quote_collateral(
            platform_info.fmspc,
            platform_info.is_platform_ca,
            parsed_quote.tee_type(),
            &pcs,
        )
        .await
        .expect("fetch collateral");

        let res = ecdsa_quote_verification(quote_bin.as_slice(), Some(collateral));
        assert!(res.is_ok(), "{res:?}");
    }
}
