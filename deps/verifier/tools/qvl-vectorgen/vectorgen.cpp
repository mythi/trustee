// Copyright (c) 2026 Confidential Containers Project Authors
//
// SPDX-License-Identifier: Apache-2.0

// qvl-vectorgen: generates DCAP quote verification test vectors with the
// Intel DCAP QVL's own test generators, and labels each vector with what the
// QVL reference implementation (qvl_core_verify_quote) returns for it.
//
// Every vector uses a realistic DCAP PKI under a test root: a root CA, the
// PCK Platform/Processor CAs, a TCB Signing certificate and a PCK leaf
// certificate with the SGX extension, the PCK chain embedded in the quote
// (certification data type 5), and both CRLs.
//
// Usage: qvl-vectorgen <output directory>

#include "DigestUtils.h"
#include "EcdsaSignatureGenerator.h"
#include "IdentityGenerator.h"
#include "KeyHelpers.h"
#include "QuoteUtils.h"
#include "QuoteV3Generator.h"
#include "QuoteV4Generator.h"
#include "QuoteV5Generator.h"
#include "TcbInfoJsonGenerator.h"
#include "X509CertGenerator.h"
#include "X509CrlGenerator.h"
#include <QuoteVerification/QuoteConstants.h>
#include <qvl_common_defs.h>
#include <qvl_core.h>
#include <sgx_ql_lib_common.h>
#include <sgx_qve_header.h>

#include <ctime>
#include <fstream>
#include <functional>
#include <optional>
#include <iostream>
#include <sstream>
#include <sys/stat.h>

using namespace intel::sgx::dcap;
using namespace intel::sgx::dcap::test;
using intel::sgx::dcap::parser::test::X509CertGenerator;
namespace x509 = intel::sgx::dcap::parser::x509;

using Svn16 = std::array<uint8_t, 16>;

namespace {

// ---- output helpers ---------------------------------------------------------

void write_file(const std::string &path, const void *data, size_t size)
{
    std::ofstream f(path, std::ios::binary);
    f.write(static_cast<const char *>(data), static_cast<std::streamsize>(size));
}
void write_file(const std::string &path, const std::string &s) { write_file(path, s.data(), s.size()); }
void write_file(const std::string &path, const Bytes &b) { write_file(path, b.data(), b.size()); }

std::string json_str(const std::string &s)
{
    std::string out = "\"";
    for (char c : s) {
        if (c == '"' || c == '\\') out += '\\';
        out += c;
    }
    return out + "\"";
}

std::string hex(const uint8_t *data, size_t size)
{
    static const char *digits = "0123456789abcdef";
    std::string out;
    for (size_t i = 0; i < size; i++) {
        out += digits[data[i] >> 4];
        out += digits[data[i] & 0xf];
    }
    return out;
}

const char *quote3_error_name(quote3_error_t e)
{
    switch (e) {
#define NAME(x) case x: return #x;
        NAME(SGX_QL_SUCCESS)
        NAME(SGX_QL_ERROR_UNEXPECTED)
        NAME(SGX_QL_ERROR_INVALID_PARAMETER)
        NAME(SGX_QL_ERROR_OUT_OF_MEMORY)
        NAME(SGX_QL_ERROR_ECDSA_ID_MISMATCH)
        NAME(SGX_QL_PATHNAME_BUFFER_OVERFLOW_ERROR)
        NAME(SGX_QL_FILE_ACCESS_ERROR)
        NAME(SGX_QL_ERROR_STORED_KEY)
        NAME(SGX_QL_ERROR_PUB_KEY_ID_MISMATCH)
        NAME(SGX_QL_ERROR_INVALID_PCE_SIG_SCHEME)
        NAME(SGX_QL_ATT_KEY_BLOB_ERROR)
        NAME(SGX_QL_UNSUPPORTED_ATT_KEY_ID)
        NAME(SGX_QL_UNSUPPORTED_LOADING_POLICY)
        NAME(SGX_QL_INTERFACE_UNAVAILABLE)
        NAME(SGX_QL_PLATFORM_LIB_UNAVAILABLE)
        NAME(SGX_QL_ATT_KEY_NOT_INITIALIZED)
        NAME(SGX_QL_ATT_KEY_CERT_DATA_INVALID)
        NAME(SGX_QL_NO_PLATFORM_CERT_DATA)
        NAME(SGX_QL_OUT_OF_EPC)
        NAME(SGX_QL_ERROR_REPORT)
        NAME(SGX_QL_ENCLAVE_LOST)
        NAME(SGX_QL_INVALID_REPORT)
        NAME(SGX_QL_ENCLAVE_LOAD_ERROR)
        NAME(SGX_QL_UNABLE_TO_GENERATE_QE_REPORT)
        NAME(SGX_QL_KEY_CERTIFCATION_ERROR)
        NAME(SGX_QL_NETWORK_ERROR)
        NAME(SGX_QL_MESSAGE_ERROR)
        NAME(SGX_QL_NO_QUOTE_COLLATERAL_DATA)
        NAME(SGX_QL_QUOTE_CERTIFICATION_DATA_UNSUPPORTED)
        NAME(SGX_QL_QUOTE_FORMAT_UNSUPPORTED)
        NAME(SGX_QL_UNABLE_TO_GENERATE_REPORT)
        NAME(SGX_QL_QE_REPORT_INVALID_SIGNATURE)
        NAME(SGX_QL_QE_REPORT_UNSUPPORTED_FORMAT)
        NAME(SGX_QL_PCK_CERT_UNSUPPORTED_FORMAT)
        NAME(SGX_QL_PCK_CERT_CHAIN_ERROR)
        NAME(SGX_QL_TCBINFO_UNSUPPORTED_FORMAT)
        NAME(SGX_QL_TCBINFO_MISMATCH)
        NAME(SGX_QL_QEIDENTITY_UNSUPPORTED_FORMAT)
        NAME(SGX_QL_QEIDENTITY_MISMATCH)
        NAME(SGX_QL_TCB_OUT_OF_DATE)
        NAME(SGX_QL_TCB_OUT_OF_DATE_CONFIGURATION_NEEDED)
        NAME(SGX_QL_SGX_ENCLAVE_IDENTITY_OUT_OF_DATE)
        NAME(SGX_QL_SGX_ENCLAVE_REPORT_ISVSVN_OUT_OF_DATE)
        NAME(SGX_QL_QE_IDENTITY_OUT_OF_DATE)
        NAME(SGX_QL_SGX_TCB_INFO_EXPIRED)
        NAME(SGX_QL_SGX_PCK_CERT_CHAIN_EXPIRED)
        NAME(SGX_QL_SGX_CRL_EXPIRED)
        NAME(SGX_QL_SGX_SIGNING_CERT_CHAIN_EXPIRED)
        NAME(SGX_QL_SGX_ENCLAVE_IDENTITY_EXPIRED)
        NAME(SGX_QL_PCK_REVOKED)
        NAME(SGX_QL_TCB_REVOKED)
        NAME(SGX_QL_TCB_CONFIGURATION_NEEDED)
        NAME(SGX_QL_UNABLE_TO_GET_COLLATERAL)
        NAME(SGX_QL_ERROR_INVALID_PRIVILEGE)
        NAME(SGX_QL_NO_QVE_IDENTITY_DATA)
        NAME(SGX_QL_CRL_UNSUPPORTED_FORMAT)
        NAME(SGX_QL_QEIDENTITY_CHAIN_ERROR)
        NAME(SGX_QL_TCBINFO_CHAIN_ERROR)
        NAME(SGX_QL_ERROR_QVL_QVE_MISMATCH)
        NAME(SGX_QL_TCB_SW_HARDENING_NEEDED)
        NAME(SGX_QL_TCB_CONFIGURATION_AND_SW_HARDENING_NEEDED)
        NAME(SGX_QL_UNSUPPORTED_MODE)
        NAME(SGX_QL_NO_DEVICE)
        NAME(SGX_QL_SERVICE_UNAVAILABLE)
        NAME(SGX_QL_NETWORK_FAILURE)
        NAME(SGX_QL_SERVICE_TIMEOUT)
        NAME(SGX_QL_ERROR_BUSY)
        NAME(SGX_QL_UNKNOWN_MESSAGE_RESPONSE)
        NAME(SGX_QL_PERSISTENT_STORAGE_ERROR)
        NAME(SGX_QL_ERROR_MESSAGE_PARSING_ERROR)
        NAME(SGX_QL_PLATFORM_UNKNOWN)
        NAME(SGX_QL_UNKNOWN_API_VERSION)
        NAME(SGX_QL_CERTS_UNAVAILABLE)
        NAME(SGX_QL_QVEIDENTITY_MISMATCH)
        NAME(SGX_QL_QVE_OUT_OF_DATE)
        NAME(SGX_QL_PSW_NOT_AVAILABLE)
        NAME(SGX_QL_COLLATERAL_VERSION_NOT_SUPPORTED)
        NAME(SGX_QL_TDX_MODULE_MISMATCH)
        NAME(SGX_QL_QEIDENTITY_NOT_FOUND)
        NAME(SGX_QL_TCBINFO_NOT_FOUND)
        NAME(SGX_QL_INTERNAL_SERVER_ERROR)
        NAME(SGX_QL_SUPPLEMENTAL_DATA_VERSION_NOT_SUPPORTED)
        NAME(SGX_QL_ROOT_CA_UNTRUSTED)
        NAME(SGX_QL_TCB_NOT_SUPPORTED)
        NAME(SGX_QL_CONFIG_INVALID_JSON)
        NAME(SGX_QL_RESULT_INVALID_SIGNATURE)
        NAME(SGX_QL_QAEIDENTITY_MISMATCH)
        NAME(SGX_QL_QAE_OUT_OF_DATE)
        NAME(SGX_QL_QUOTE_HASH_MISMATCH)
        NAME(SGX_QL_REPORT_DATA_MISMATCH)
#undef NAME
    default: return "UNKNOWN";
    }
}

const char *qv_result_name(sgx_ql_qv_result_t r)
{
    switch (r) {
#define NAME(x) case x: return #x;
        NAME(SGX_QL_QV_RESULT_OK)
        NAME(SGX_QL_QV_RESULT_CONFIG_NEEDED)
        NAME(SGX_QL_QV_RESULT_OUT_OF_DATE)
        NAME(SGX_QL_QV_RESULT_OUT_OF_DATE_CONFIG_NEEDED)
        NAME(SGX_QL_QV_RESULT_INVALID_SIGNATURE)
        NAME(SGX_QL_QV_RESULT_REVOKED)
        NAME(SGX_QL_QV_RESULT_UNSPECIFIED)
        NAME(SGX_QL_QV_RESULT_SW_HARDENING_NEEDED)
        NAME(SGX_QL_QV_RESULT_CONFIG_AND_SW_HARDENING_NEEDED)
        NAME(SGX_QL_QV_RESULT_TD_RELAUNCH_ADVISED)
        NAME(SGX_QL_QV_RESULT_TD_RELAUNCH_ADVISED_CONFIG_NEEDED)
#undef NAME
    default: return "UNKNOWN";
    }
}

// ---- scenario model -----------------------------------------------------------

enum class Tee { SgxV3, SgxV4, TdxV4, TdxV5Tdx15 };

bool is_sgx(Tee tee) { return tee == Tee::SgxV3 || tee == Tee::SgxV4; }

const char *tee_name(Tee tee)
{
    switch (tee) {
    case Tee::SgxV3: return "SGX v3";
    case Tee::SgxV4: return "SGX v4";
    case Tee::TdxV4: return "TDX v4";
    case Tee::TdxV5Tdx15: return "TDX v5 (TD Report 1.5)";
    }
    return "?";
}

std::array<TcbComponent, 16> components(const Svn16 &svns)
{
    std::array<TcbComponent, 16> out{};
    for (size_t i = 0; i < 16; i++) out[i] = {svns[i], "", ""};
    return out;
}

Svn16 svns(uint8_t value)
{
    Svn16 s{};
    s.fill(value);
    return s;
}

Svn16 with(Svn16 s, size_t index, uint8_t value)
{
    s[index] = value;
    return s;
}

// TDX TCB SVNs with TEE TCB SVN[1] (the TDX Module version) 0.
Svn16 tdx_svns(uint8_t value) { return with(svns(value), 1, 0); }

TcbLevelV3 level(const Svn16 &sgx, int pcesvn, const Svn16 &tdx, const std::string &status,
                 const std::string &date, std::vector<std::string> advisories = {})
{
    return TcbLevelV3{components(sgx), components(tdx), pcesvn, status, date, std::move(advisories)};
}

// Offsets into a quote built by build_quote(): the QE Authentication Data is
// empty, so everything after the attestation key is at a fixed offset.
struct Layout {
    size_t signed_end;     // end of header + body (what the attestation key signs)
    size_t signature;      // quote signature
    size_t attest_key;     // attestation public key
    size_t outer_cert;     // v4/v5: certification data type 6 (QE Report certification data)
    size_t qe_report;      // QE Report body
    size_t qe_report_sig;  // QE Report signature
    size_t pck_cert;       // PCK certification data (type 5) header: type, size
};

Layout layout(Tee tee)
{
    Layout l{};
    l.signed_end = tee == Tee::TdxV4 ? 48 + 584 : tee == Tee::TdxV5Tdx15 ? 48 + 6 + 648 : 48 + 384;
    l.signature = l.signed_end + 4;
    l.attest_key = l.signature + 64;
    l.outer_cert = l.attest_key + 64;
    l.qe_report = tee == Tee::SgxV3 ? l.outer_cert : l.outer_cert + 6;
    l.qe_report_sig = l.qe_report + 384;
    l.pck_cert = l.qe_report_sig + 64 + 2;
    return l;
}

struct Scenario {
    std::string name;
    std::string description;
    Tee tee = Tee::TdxV4;

    // PCK certificate (platform TCB)
    Svn16 cpusvn = svns(5);
    uint16_t pcesvn = 11;
    // TD report TEE TCB SVNs (TDX); tee_tcb_svn2 is TD Report 1.5 only.
    // TEE TCB SVN[1] is the TDX Module version: 0 means no TDX Module identity.
    Svn16 tee_tcb_svn = tdx_svns(3);
    Svn16 tee_tcb_svn2 = tdx_svns(3);
    std::array<uint8_t, 48> mrsigner_seam{};
    std::array<uint8_t, 8> seam_attributes{};
    // QE report
    uint16_t qe_isvsvn = 6;

    // TCB Info
    std::vector<TcbLevelV3> tcb_levels;
    uint32_t tcb_eval_num = 17;
    uint32_t tcb_type = 0;
    TdxModule tdx_module{std::vector<uint8_t>(48, 0x00), std::vector<uint8_t>(8, 0x00), std::vector<uint8_t>(8, 0xFF)};
    bool include_module_identities = false;
    std::vector<TdxModuleIdentity> module_identities;
    // QE Identity
    std::vector<IdentityTcbLevelModel> qe_levels;
    uint32_t qe_eval_num = 17;

    // Revocation
    bool revoke_pck = false;
    bool revoke_pck_ca = false;
    bool revoke_tcb_signing = false;
    // PCK CRL nextUpdate, seconds relative to the generation time (0: the PKI default)
    long pck_crl_next_update = 0;

    // Expiration check date, seconds relative to the generation time
    long check_date_offset = 0;

    // ---- input mutations (all off by default) ----
    // Applied to the built and signed quote; with resign_quote, the quote
    // signature is recomputed afterwards, so only the mutated field is wrong.
    std::function<void(Bytes &, const Layout &)> mutate_quote;
    bool resign_quote = false;
    // QE Report ReportData that doesn't bind the attestation key (QE Report
    // signed over it, so only the binding is wrong).
    bool qe_report_data_mismatch = false;
    // PCK CA: the PCK Platform CA (multi-package platforms) instead of the
    // Processor CA, with the Platform CA PCK certificate's extension fields.
    bool platform_ca = false;
    Bytes platform_instance_id = Bytes(16, 0xbb);
    bool dynamic_platform = true;
    bool cached_keys = false;
    bool smt_enabled = true;
    int sgx_type = 0;
    // An extra, unknown field in the PCK certificate's SGX extension.
    bool unexpected_extension = false;
    // Keep the generator's BER-encoded configuration flags (see der_booleans).
    bool ber_booleans = false;
    // PCK CRL from the other PCK CA than the quote's.
    bool pck_crl_from_other_ca = false;
    // PCK chain in the quote.
    enum class PckChain { Normal, RogueRoot, RogueIssuerKey, NoRoot } pck_chain = PckChain::Normal;
    long pck_not_before = 0;  // seconds relative to generation time; 0: the PKI default
    long pck_not_after = 0;   // seconds relative to generation time; 0: the PKI default
    // QE Identity changed after the quote's QE Report was made from it.
    std::function<void(EnclaveIdentityVectorModel &)> mutate_qe_identity;
    // TCB Info platform.
    std::string tcb_fmspc = "00906EA10000";
    std::string tcb_pce_id = "0000";
    // Collateral (TCB Info and QE Identity) for a different TEE than the quote.
    std::optional<Tee> collateral_tee;
    // Signed collateral bytes, mutated after signing.
    std::function<void(std::string &)> mutate_tcb_info;
    std::function<void(std::string &)> mutate_qe_identity_json;
    bool rogue_tcb_info_signer = false;
    bool rogue_qe_identity_signer = false;
    std::string tcb_info_issue_date;      // empty: kIssueDate
    std::string tcb_info_next_update;     // empty: kNextUpdate
    std::string qe_identity_next_update;  // empty: kNextUpdate
    // CRLs.
    std::function<void(Bytes &)> mutate_pck_crl;
    bool root_ca_crl_by_pck_ca = false;
    bool pck_crl_by_rogue_ca = false;
    long pck_crl_this_update = 0;  // seconds relative to generation time
};

const std::string kIssueDate = "2025-01-01T00:00:00Z";
const std::string kNextUpdate = "2045-01-01T00:00:00Z";

Scenario baseline(Tee tee, const std::string &name, const std::string &description)
{
    Scenario s;
    s.tee = tee;
    s.name = name;
    s.description = description;
    // Latest level first, as in Intel TCB Info.
    s.tcb_levels = {
        level(svns(5), 11, tdx_svns(3), "UpToDate", "2025-06-01T00:00:00Z"),
        level(svns(4), 10, tdx_svns(2), "OutOfDate", "2024-06-01T00:00:00Z", {"INTEL-SA-00001"}),
    };
    s.qe_levels = {
        {6, "2025-05-01T00:00:00Z", "UpToDate", {}},
        {5, "2024-05-01T00:00:00Z", "OutOfDate", {"INTEL-SA-00010"}},
        {4, "2023-05-01T00:00:00Z", "Revoked", {"INTEL-SA-00011"}},
    };
    return s;
}

// ---- PKI ----------------------------------------------------------------------

x509::DistinguishedName dn(const std::string &cn) { return {"", cn, "US", "Intel Corporation", "Santa Clara", "CA"}; }

Bytes crl_der(const crypto::X509_CRL_uptr &crl)
{
    unsigned char *buf = nullptr;
    int len = i2d_X509_CRL(crl.get(), &buf);
    Bytes out(buf, buf + len);
    OPENSSL_free(buf);
    return out;
}

// PCESVN as a minimal DER INTEGER body (big endian, no leading zero unless needed).
Bytes pcesvn_be(uint16_t pcesvn)
{
    Bytes b = {static_cast<uint8_t>(pcesvn >> 8), static_cast<uint8_t>(pcesvn)};
    if (b[0] == 0 && !(b[1] & 0x80)) b.erase(b.begin());
    return b;
}

struct Pki {
    X509CertGenerator certs;
    X509CrlGenerator crls;
    long not_before = -86400;
    long not_after = 3600L * 24 * 365 * 20;
    crypto::EVP_PKEY_uptr root_key = certs.generateEcKeypair();
    crypto::EVP_PKEY_uptr ca_key = certs.generateEcKeypair();
    crypto::EVP_PKEY_uptr tcb_key = certs.generateEcKeypair();
    crypto::X509_uptr root = certs.generateCaCert(2, {0x01}, not_before, not_after, root_key.get(), root_key.get(),
                                                  dn("Intel SGX Root CA"), dn("Intel SGX Root CA"));
    crypto::X509_uptr ca = certs.generateCaCert(2, {0x02}, not_before, not_after, ca_key.get(), root_key.get(),
                                                dn("Intel SGX PCK Processor CA"), dn("Intel SGX Root CA"));
    crypto::EVP_PKEY_uptr platform_ca_key = certs.generateEcKeypair();
    crypto::X509_uptr platform_ca =
        certs.generateCaCert(2, {0x04}, not_before, not_after, platform_ca_key.get(), root_key.get(),
                             dn("Intel SGX PCK Platform CA"), dn("Intel SGX Root CA"));
    crypto::X509_uptr tcb = certs.generateTcbSigningCert(2, {0x03}, not_before, not_after, tcb_key.get(), root_key.get(),
                                                         dn("Intel SGX TCB Signing"), dn("Intel SGX Root CA"));
    uint8_t next_serial = 0x10;

    std::string pem(const crypto::X509_uptr &cert) { return certs.x509ToString(cert.get()); }
};

const Bytes kPpid(16, 0xaa);
const Bytes kPceId = {0x00, 0x00};
const Bytes kFmspc = {0x00, 0x90, 0x6e, 0xa1, 0x00, 0x00};

std::array<uint8_t, 64> sign_raw(const Bytes &data, EVP_PKEY *key)
{
    auto sig = EcdsaSignatureGenerator::signECDSA_SHA256(data, key);
    std::array<uint8_t, 64> raw{};
    std::copy_n(sig.begin(), raw.size(), raw.begin());
    return raw;
}

std::string signed_json(const std::string &field, const std::string &body, EVP_PKEY *key)
{
    auto sig = EcdsaSignatureGenerator::signatureToHexString(
        EcdsaSignatureGenerator::signECDSA_SHA256(Bytes(body.begin(), body.end()), key));
    return "{\"" + field + "\":" + body + ",\"signature\":\"" + sig + "\"}";
}

template <typename Report>
void apply_identity(Report &report, const EnclaveIdentityVectorModel &identity, uint16_t isvsvn)
{
    std::copy_n(identity.attributes.begin(), report.attributes.size(), report.attributes.begin());
    std::copy_n(identity.mrsigner.begin(), report.mrSigner.size(), report.mrSigner.begin());
    uint32_t misc = 0;
    for (size_t i = 0; i < 4; i++) misc |= static_cast<uint32_t>(identity.miscselect[i]) << (8 * i);
    report.miscSelect = misc;
    report.isvProdID = identity.isvprodid;
    report.isvSvn = isvsvn;
}

// QE Report binding: sha256(attestation key || QE authentication data) || 32 zero bytes.
std::array<uint8_t, 64> binding(const std::array<uint8_t, 64> &ak_pub)
{
    auto digest = DigestUtils::sha256DigestArray(Bytes(ak_pub.begin(), ak_pub.end()));
    std::array<uint8_t, 64> out{};
    std::copy_n(digest.begin(), 32, out.begin());
    return out;
}

Bytes build_quote(const Scenario &s, const EnclaveIdentityVectorModel &identity, const std::string &pck_chain,
                  EVP_PKEY *pck_key, EVP_PKEY *ak_key)
{
    const auto ak_pub = getRawPub(*ak_key);
    const Bytes chain(pck_chain.begin(), pck_chain.end());

    if (s.tee == Tee::SgxV3) {
        QuoteV3Generator q;
        q.getHeader().attestationKeyType = constants::ECDSA_256_WITH_P256_CURVE;
        q.getHeader().qeVendorId = constants::INTEL_QE_VENDOR_ID;
        q.getEnclaveReport().cpuSvn = s.cpusvn;
        QuoteV3Generator::EnclaveReport qe_report{};
        apply_identity(qe_report, identity, s.qe_isvsvn);
        qe_report.reportData = binding(ak_pub);
        if (s.qe_report_data_mismatch) qe_report.reportData[0] ^= 0x01;
        q.withCertificationData(constants::PCK_ID_PCK_CERT_CHAIN, chain);
        q.getAuthSize() = QUOTE_V3_AUTH_DATA_MIN_SIZE + static_cast<uint32_t>(chain.size());
        q.getAuthData().ecdsaAttestationKey.publicKey = ak_pub;
        q.getAuthData().qeReport = qe_report;
        q.getAuthData().qeReportSignature.signature = sign_raw(qe_report.bytes(), pck_key);
        q.getAuthData().qeAuthData = {0, {}};
        q.getAuthData().ecdsaSignature.signature =
            sign_raw(q.getHeader().bytes() + q.getEnclaveReport().bytes(), ak_key);
        return q.buildQuote();
    }

    if (s.tee == Tee::SgxV4 || s.tee == Tee::TdxV4) {
        QuoteV4Generator q;
        q.getHeader().attestationKeyType = constants::ECDSA_256_WITH_P256_CURVE;
        q.getHeader().qeVendorId = constants::INTEL_QE_VENDOR_ID;
        QuoteV4Generator::QEReportCertificationData qe{};
        apply_identity(qe.qeReport, identity, s.qe_isvsvn);
        qe.qeReport.reportData = binding(ak_pub);
        if (s.qe_report_data_mismatch) qe.qeReport.reportData[0] ^= 0x01;
        qe.qeAuthData = {0, {}};
        qe.certificationData = {constants::PCK_ID_PCK_CERT_CHAIN, static_cast<uint32_t>(chain.size()), chain};
        qe.qeReportSignature.signature = sign_raw(qe.qeReport.bytes(), pck_key);
        const auto qe_bytes = qe.bytes();
        q.withCertificationData(constants::PCK_ID_QE_REPORT_CERTIFICATION_DATA, qe_bytes);
        q.getAuthSize() = 134 + static_cast<uint32_t>(qe_bytes.size());
        q.getAuthData().ecdsaAttestationKey.publicKey = ak_pub;
        if (s.tee == Tee::SgxV4) {
            q.getHeader().teeType = constants::TEE_TYPE_SGX;
            q.getEnclaveReport().cpuSvn = s.cpusvn;
            q.getAuthData().ecdsaSignature.signature =
                sign_raw(q.getHeader().bytes() + q.getEnclaveReport().bytes(), ak_key);
            return q.buildSgxQuote();
        }
        q.getHeader().teeType = constants::TEE_TYPE_TDX;
        q.getTdReport().teeTcbSvn = s.tee_tcb_svn;
        q.getTdReport().mrSignerSeam = s.mrsigner_seam;
        q.getTdReport().seamAttributes = s.seam_attributes;
        q.getAuthData().ecdsaSignature.signature =
            sign_raw(q.getHeader().bytes() + q.getTdReport().bytes(), ak_key);
        return q.buildTdxQuote();
    }

    // TDX v5 with a TD Report 1.5 body
    QuoteV5Generator q;
    q.getHeader().attestationKeyType = constants::ECDSA_256_WITH_P256_CURVE;
    q.getHeader().teeType = constants::TEE_TYPE_TDX;
    q.getHeader().qeVendorId = constants::INTEL_QE_VENDOR_ID;
    q.getBody().type = 3;
    q.getBody().size = 648;
    q.getTdReport15().teeTcbSvn = s.tee_tcb_svn;
    q.getTdReport15().teeTcbSvn2 = s.tee_tcb_svn2;
    q.getTdReport15().mrSignerSeam = s.mrsigner_seam;
    q.getTdReport15().seamAttributes = s.seam_attributes;
    QuoteV5Generator::QEReportCertificationData qe{};
    apply_identity(qe.qeReport, identity, s.qe_isvsvn);
    qe.qeReport.reportData = binding(ak_pub);
    if (s.qe_report_data_mismatch) qe.qeReport.reportData[0] ^= 0x01;
    qe.qeAuthData = {0, {}};
    qe.certificationData = {constants::PCK_ID_PCK_CERT_CHAIN, static_cast<uint32_t>(chain.size()), chain};
    qe.qeReportSignature.signature = sign_raw(qe.qeReport.bytes(), pck_key);
    const auto qe_bytes = qe.bytes();
    q.withCertificationData(constants::PCK_ID_QE_REPORT_CERTIFICATION_DATA, qe_bytes);
    q.getAuthSize() = 134 + static_cast<uint32_t>(qe_bytes.size());
    q.getAuthData().ecdsaAttestationKey.publicKey = ak_pub;
    q.getAuthData().ecdsaSignature.signature =
        sign_raw(q.getHeader().bytes() + q.getBody().bytes() + q.getTdReport15().bytes(), ak_key);
    return q.buildTdx15Quote();
}

// QVL's test generator encodes the PCK certificate's configuration flags
// (BOOLEAN TRUE) as 0x01, valid BER but not DER; Intel's certificates use
// DER's 0xFF. Rewrites them to DER and re-signs the certificate.
void der_booleans(X509 *cert, EVP_PKEY *issuer_key)
{
    ASN1_OBJECT *sgx_oid = OBJ_txt2obj("1.2.840.113741.1.13.1", 1);
    const int idx = X509_get_ext_by_OBJ(cert, sgx_oid, -1);
    ASN1_OBJECT_free(sgx_oid);
    if (idx < 0) throw std::runtime_error("PCK certificate without the SGX extension");
    ASN1_OCTET_STRING *data = X509_EXTENSION_get_data(X509_get_ext(cert, idx));
    Bytes b(data->data, data->data + data->length);
    // OID 1.2.840.113741.1.13.1.7.x (configuration flags), BOOLEAN 0x01.
    const Bytes flag_oid = {0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf8, 0x4d, 0x01, 0x0d, 0x01, 0x07};
    for (size_t i = 0; i + flag_oid.size() + 4 <= b.size(); i++) {
        if (!std::equal(flag_oid.begin(), flag_oid.end(), b.begin() + i)) continue;
        const size_t v = i + flag_oid.size() + 1;
        if (b[v] == 0x01 && b[v + 1] == 0x01 && b[v + 2] == 0x01) b[v + 2] = 0xff;
    }
    ASN1_OCTET_STRING_set(data, b.data(), static_cast<int>(b.size()));
    if (X509_sign(cert, issuer_key, EVP_sha256()) == 0) throw std::runtime_error("X509_sign failed");
}

// ---- vector generation ----------------------------------------------------------

std::string generate(Pki &pki, Pki &rogue, const Scenario &s, const std::string &out_dir)
{
    const std::string dir = out_dir + "/" + s.name;
    mkdir(dir.c_str(), 0755);

    // PCK leaf with the SGX extension, signed by the PCK Processor CA.
    auto pck_key = pki.certs.generateEcKeypair();
    auto ak_key = pki.certs.generateEcKeypair();
    const Bytes pck_serial = {pki.next_serial++};
    const bool rogue_issuer = s.pck_chain == Scenario::PckChain::RogueRoot ||
                              s.pck_chain == Scenario::PckChain::RogueIssuerKey;
    // The PCK CA: Processor or Platform, in this PKI and in the rogue one.
    const crypto::X509_uptr &pck_ca = s.platform_ca ? pki.platform_ca : pki.ca;
    const crypto::X509_uptr &rogue_pck_ca = s.platform_ca ? rogue.platform_ca : rogue.ca;
    EVP_PKEY *pck_ca_key = s.platform_ca ? pki.platform_ca_key.get() : pki.ca_key.get();
    EVP_PKEY *rogue_pck_ca_key = s.platform_ca ? rogue.platform_ca_key.get() : rogue.ca_key.get();
    const Bytes pck_ca_serial = {static_cast<uint8_t>(s.platform_ca ? 0x04 : 0x02)};
    const std::string pck_ca_name = s.platform_ca ? "Intel SGX PCK Platform CA" : "Intel SGX PCK Processor CA";
    auto pck = pki.certs.generatePCKCert(
        2, pck_serial, s.pck_not_before ? s.pck_not_before : pki.not_before,
        s.pck_not_after ? s.pck_not_after : pki.not_after, pck_key.get(), rogue_issuer ? rogue_pck_ca_key : pck_ca_key,
        dn("Intel SGX PCK Certificate"), dn(pck_ca_name), kPpid, Bytes(s.cpusvn.begin(), s.cpusvn.end()),
        pcesvn_be(s.pcesvn), kPceId, kFmspc, s.sgx_type, s.platform_ca ? s.platform_instance_id : Bytes{},
        s.platform_ca && s.dynamic_platform, s.platform_ca && s.cached_keys, s.platform_ca && s.smt_enabled,
        s.unexpected_extension);
    if (!s.ber_booleans) der_booleans(pck.get(), rogue_issuer ? rogue_pck_ca_key : pck_ca_key);
    std::string pck_chain;
    switch (s.pck_chain) {
    case Scenario::PckChain::RogueRoot: pck_chain = pki.pem(pck) + rogue.pem(rogue_pck_ca) + rogue.pem(rogue.root); break;
    case Scenario::PckChain::NoRoot: pck_chain = pki.pem(pck) + pki.pem(pck_ca); break;
    default: pck_chain = pki.pem(pck) + pki.pem(pck_ca) + pki.pem(pki.root); break;
    }

    // CRLs: the Root CA CRL (issued by the root) and the PCK CRL (issued by the PCK CA).
    std::vector<Bytes> root_revoked = {{0x7f, 0x01}};
    std::vector<Bytes> pck_revoked = {{0x7f, 0x02}, {0x7f, 0x03}};
    if (s.revoke_pck_ca) root_revoked.push_back(pck_ca_serial);
    if (s.revoke_tcb_signing) root_revoked.push_back({0x03});
    if (s.revoke_pck) pck_revoked.push_back(pck_serial);
    const Bytes root_ca_crl = crl_der(pki.crls.generateCRL(CRLVersion::CRL_VERSION_2, 0, pki.not_after,
                                                           s.root_ca_crl_by_pck_ca ? pki.ca : pki.root, root_revoked));
    // The PCK CA that issues the PCK CRL: normally the quote's.
    const crypto::X509_uptr &pck_crl_ca =
        s.pck_crl_by_rogue_ca ? rogue_pck_ca
                              : s.pck_crl_from_other_ca ? (s.platform_ca ? pki.ca : pki.platform_ca) : pck_ca;
    Bytes pck_crl = crl_der(pki.crls.generateCRL(CRLVersion::CRL_VERSION_2, s.pck_crl_this_update,
                                                 s.pck_crl_next_update ? s.pck_crl_next_update : pki.not_after,
                                                 pck_crl_ca, pck_revoked));
    if (s.mutate_pck_crl) s.mutate_pck_crl(pck_crl);

    // TCB Info and QE Identity, signed by the TCB Signing certificate.
    const Tee collateral_tee = s.collateral_tee.value_or(s.tee);
    const std::string tcb_info_body = tcbInfoJsonV3Body(
        is_sgx(collateral_tee) ? "SGX" : "TDX", 3, s.tcb_info_issue_date.empty() ? kIssueDate : s.tcb_info_issue_date,
        s.tcb_info_next_update.empty() ? kNextUpdate : s.tcb_info_next_update, s.tcb_fmspc, s.tcb_pce_id, s.tcb_type,
        s.tcb_eval_num, s.tcb_levels, !is_sgx(collateral_tee), s.tdx_module, s.include_module_identities,
        s.module_identities);
    std::string tcb_info =
        signed_json("tcbInfo", tcb_info_body, s.rogue_tcb_info_signer ? rogue.tcb_key.get() : pki.tcb_key.get());
    if (s.mutate_tcb_info) s.mutate_tcb_info(tcb_info);

    EnclaveIdentityVectorModel identity(kIssueDate);
    identity.id = is_sgx(s.tee) ? "QE" : "TD_QE";
    identity.version = 2;
    identity.issueDate = kIssueDate;
    identity.nextUpdate = kNextUpdate;
    identity.tcbEvaluationDataNumber = s.qe_eval_num;
    identity.tcbLevels = s.qe_levels;
    // The QE Identity as served, possibly differing from the one the quote's
    // QE Report was made from.
    EnclaveIdentityVectorModel served_identity = identity;
    served_identity.id = is_sgx(collateral_tee) ? "QE" : "TD_QE";
    if (!s.qe_identity_next_update.empty()) served_identity.nextUpdate = s.qe_identity_next_update;
    if (s.mutate_qe_identity) s.mutate_qe_identity(served_identity);
    std::string qe_identity = signed_json("enclaveIdentity", served_identity.toJSON(),
                                          s.rogue_qe_identity_signer ? rogue.tcb_key.get() : pki.tcb_key.get());
    if (s.mutate_qe_identity_json) s.mutate_qe_identity_json(qe_identity);
    const std::string tcb_signing_chain = pki.pem(pki.tcb) + pki.pem(pki.root);
    const std::string tcb_info_issuer_chain =
        s.rogue_tcb_info_signer ? rogue.pem(rogue.tcb) + rogue.pem(rogue.root) : tcb_signing_chain;
    const std::string qe_identity_issuer_chain =
        s.rogue_qe_identity_signer ? rogue.pem(rogue.tcb) + rogue.pem(rogue.root) : tcb_signing_chain;
    const std::string pck_crl_issuer_chain =
        s.pck_crl_by_rogue_ca ? rogue.pem(pck_crl_ca) + rogue.pem(rogue.root) : pki.pem(pck_crl_ca) + pki.pem(pki.root);

    Bytes quote = build_quote(s, identity, pck_chain, pck_key.get(), ak_key.get());
    if (s.mutate_quote) {
        const Layout l = layout(s.tee);
        s.mutate_quote(quote, l);
        if (s.resign_quote) {
            const auto sig = sign_raw(Bytes(quote.begin(), quote.begin() + l.signed_end), ak_key.get());
            std::copy(sig.begin(), sig.end(), quote.begin() + l.signature);
        }
    }

    write_file(dir + "/quote.dat", quote);
    write_file(dir + "/root_ca_crl.der", root_ca_crl);
    write_file(dir + "/pck_crl.der", pck_crl);
    write_file(dir + "/pck_crl_issuer_chain.pem", pck_crl_issuer_chain);
    write_file(dir + "/tcb_info.json", tcb_info);
    write_file(dir + "/tcb_info_issuer_chain.pem", tcb_info_issuer_chain);
    write_file(dir + "/qe_identity.json", qe_identity);
    write_file(dir + "/qe_identity_issuer_chain.pem", qe_identity_issuer_chain);

    // Label with the QVL reference implementation. Collateral version 3.1:
    // CRLs are raw DER; string items include their NUL terminator.
    sgx_ql_qve_collateral_t collateral{};
    collateral.major_version = 3;
    collateral.minor_version = 1;
    collateral.tee_type = is_sgx(s.tee) ? constants::TEE_TYPE_SGX : constants::TEE_TYPE_TDX;
    collateral.pck_crl_issuer_chain = const_cast<char *>(pck_crl_issuer_chain.c_str());
    collateral.pck_crl_issuer_chain_size = static_cast<uint32_t>(pck_crl_issuer_chain.size() + 1);
    collateral.root_ca_crl = reinterpret_cast<char *>(const_cast<uint8_t *>(root_ca_crl.data()));
    collateral.root_ca_crl_size = static_cast<uint32_t>(root_ca_crl.size());
    collateral.pck_crl = reinterpret_cast<char *>(const_cast<uint8_t *>(pck_crl.data()));
    collateral.pck_crl_size = static_cast<uint32_t>(pck_crl.size());
    collateral.tcb_info_issuer_chain = const_cast<char *>(tcb_info_issuer_chain.c_str());
    collateral.tcb_info_issuer_chain_size = static_cast<uint32_t>(tcb_info_issuer_chain.size() + 1);
    collateral.tcb_info = const_cast<char *>(tcb_info.c_str());
    collateral.tcb_info_size = static_cast<uint32_t>(tcb_info.size() + 1);
    collateral.qe_identity_issuer_chain = const_cast<char *>(qe_identity_issuer_chain.c_str());
    collateral.qe_identity_issuer_chain_size = static_cast<uint32_t>(qe_identity_issuer_chain.size() + 1);
    collateral.qe_identity = const_cast<char *>(qe_identity.c_str());
    collateral.qe_identity_size = static_cast<uint32_t>(qe_identity.size() + 1);

    const auto root_key = getVectorPub(*pki.root_key);  // 0x04 || X || Y
    // Checked as of now, after everything above was issued: certificates
    // and CRLs are dated when they're generated, and the QVL reports an item
    // that isn't valid yet as expired.
    const time_t check_date = std::time(nullptr) + s.check_date_offset;
    uint32_t expiration_status = 2;
    sgx_ql_qv_result_t result = SGX_QL_QV_RESULT_UNSPECIFIED;
    sgx_ql_qv_supplemental_t supp{};
    // The caller selects the supplemental data version, as tee_verify_quote()
    // does through its descriptor: the latest one.
    supp.major_version = SUPPLEMENTAL_DATA_VERSION;
    supp.minor_version = SUPPLEMENTAL_V3_LATEST_MINOR_VERSION;
    const quote3_error_t ret = qvl_core_verify_quote(
        quote.data(), static_cast<uint32_t>(quote.size()), &collateral, check_date, &expiration_status, &result,
        sizeof(supp), reinterpret_cast<uint8_t *>(&supp), root_key.data(), static_cast<uint32_t>(root_key.size()));

    std::ostringstream m;
    m << "  {\n"
      << "    \"name\": " << json_str(s.name) << ",\n"
      << "    \"description\": " << json_str(s.description) << ",\n"
      << "    \"tee\": " << json_str(tee_name(s.tee)) << ",\n"
      << "    \"expiration_check_date\": " << check_date << ",\n"
      << "    \"qvl\": {\n"
      << "      \"quote3_error\": " << json_str(quote3_error_name(ret)) << ",\n"
      << "      \"verification_result\": " << json_str(qv_result_name(result)) << ",\n"
      << "      \"collateral_expiration_status\": " << expiration_status;
    if (ret == SGX_QL_SUCCESS) {
        m << ",\n      \"supplemental\": {\n"
          << "        \"version\": \"" << supp.major_version << "." << supp.minor_version << "\",\n"
          << "        \"earliest_issue_date\": " << supp.earliest_issue_date << ",\n"
          << "        \"latest_issue_date\": " << supp.latest_issue_date << ",\n"
          << "        \"earliest_expiration_date\": " << supp.earliest_expiration_date << ",\n"
          << "        \"tcb_level_date_tag\": " << supp.tcb_level_date_tag << ",\n"
          << "        \"pck_crl_num\": " << supp.pck_crl_num << ",\n"
          << "        \"root_ca_crl_num\": " << supp.root_ca_crl_num << ",\n"
          << "        \"tcb_eval_ref_num\": " << supp.tcb_eval_ref_num << ",\n"
          << "        \"root_key_id\": " << json_str(hex(supp.root_key_id, sizeof(supp.root_key_id))) << ",\n"
          << "        \"pck_ppid\": " << json_str(hex(supp.pck_ppid, sizeof(supp.pck_ppid))) << ",\n"
          << "        \"tcb_cpusvn\": " << json_str(hex(supp.tcb_cpusvn.svn, sizeof(supp.tcb_cpusvn.svn))) << ",\n"
          << "        \"tcb_pce_isvsvn\": " << supp.tcb_pce_isvsvn << ",\n"
          << "        \"sgx_type\": " << static_cast<int>(supp.sgx_type) << ",\n"
          << "        \"platform_instance_id\": "
          << json_str(hex(supp.platform_instance_id, sizeof(supp.platform_instance_id))) << ",\n"
          << "        \"dynamic_platform\": " << static_cast<int>(supp.dynamic_platform) << ",\n"
          << "        \"cached_keys\": " << static_cast<int>(supp.cached_keys) << ",\n"
          << "        \"smt_enabled\": " << static_cast<int>(supp.smt_enabled) << ",\n"
          << "        \"sa_list\": " << json_str(std::string(supp.sa_list, strnlen(supp.sa_list, sizeof(supp.sa_list)))) << ",\n"
          << "        \"qe_iden_status\": " << json_str(qv_result_name(supp.qe_iden_status)) << ",\n"
          << "        \"qe_iden_tcb_level_date_tag\": " << supp.qe_iden_tcb_level_date_tag << ",\n"
          << "        \"qe_iden_tcb_eval_ref_num\": " << supp.qe_iden_tcb_eval_ref_num << ",\n"
          << "        \"platform_tcb_level_date_tag\": " << supp.platform_tcb_level_date_tag << ",\n"
          << "        \"tcb_status_current\": " << json_str(qv_result_name(supp.tcb_status_current)) << ",\n"
          << "        \"tcb_date_current\": " << supp.tcb_date_current << ",\n"
          << "        \"sa_list_current\": " << json_str(std::string(supp.sa_list_current, strnlen(supp.sa_list_current, sizeof(supp.sa_list_current)))) << "\n"
          << "      }";
    }
    m << "\n    }\n  }";

    std::cerr << s.name << ": " << quote3_error_name(ret) << " / " << qv_result_name(result) << "\n";
    return m.str();
}

// ---- scenarios ------------------------------------------------------------------

void flip(Bytes &b, size_t offset) { b.at(offset) ^= 0x01; }

void put16(Bytes &b, size_t offset, uint16_t v)
{
    b.at(offset) = static_cast<uint8_t>(v);
    b.at(offset + 1) = static_cast<uint8_t>(v >> 8);
}

uint32_t get32(const Bytes &b, size_t offset)
{
    return b.at(offset) | b.at(offset + 1) << 8 | b.at(offset + 2) << 16 | static_cast<uint32_t>(b.at(offset + 3)) << 24;
}

void put32(Bytes &b, size_t offset, uint32_t v)
{
    for (size_t i = 0; i < 4; i++) b.at(offset + i) = static_cast<uint8_t>(v >> (8 * i));
}

// Flips a hex digit of the signature of signed JSON collateral.
void flip_json_signature(std::string &json)
{
    const auto pos = json.find("\"signature\":\"");
    char &c = json.at(pos + 13);
    c = c == '0' ? '1' : '0';
}

std::vector<Scenario> scenarios()
{
    std::vector<Scenario> all;
    auto add = [&](Tee tee, const std::string &name, const std::string &description,
                   const std::function<void(Scenario &)> &change = {}) {
        Scenario s = baseline(tee, name, description);
        if (change) change(s);
        all.push_back(std::move(s));
    };

    // The status of the first TCB level the platform meets.
    for (Tee tee : {Tee::TdxV4, Tee::SgxV3}) {
        const std::string t = tee == Tee::TdxV4 ? "tdx_v4" : "sgx_v3";
        for (const char *status : {"UpToDate", "SWHardeningNeeded", "ConfigurationNeeded",
                                   "ConfigurationAndSWHardeningNeeded", "OutOfDate", "OutOfDateConfigurationNeeded",
                                   "Revoked"}) {
            add(tee, t + "_platform_" + status, std::string("first matching TCB level is ") + status,
                [&](Scenario &s) { s.tcb_levels[0].tcbStatus = status; s.tcb_levels[0].advisoryIds = {"INTEL-SA-00100"}; });
        }
    }

    // Which TCB level matches.
    add(Tee::TdxV4, "tdx_v4_level_sgx_component_lower", "one SGX TCB component below the latest level: second level",
        [](Scenario &s) { s.cpusvn = with(svns(5), 7, 4); });
    add(Tee::TdxV4, "tdx_v4_level_pcesvn_lower", "PCESVN below the latest level: second level",
        [](Scenario &s) { s.pcesvn = 10; });
    add(Tee::TdxV4, "tdx_v4_level_tdx_component_lower", "one TDX TCB component below the latest level: second level",
        [](Scenario &s) { s.tee_tcb_svn = with(tdx_svns(3), 9, 2); });
    add(Tee::TdxV4, "tdx_v4_level_none", "platform below every TCB level",
        [](Scenario &s) { s.cpusvn = svns(1); });
    add(Tee::TdxV4, "tdx_v4_level_component_higher", "platform above the latest level",
        [](Scenario &s) { s.cpusvn = svns(9); s.pcesvn = 20; s.tee_tcb_svn = tdx_svns(7); });
    add(Tee::SgxV3, "sgx_v3_level_sgx_component_lower", "one SGX TCB component below the latest level: second level",
        [](Scenario &s) { s.cpusvn = with(svns(5), 0, 4); });
    add(Tee::SgxV3, "sgx_v3_level_pcesvn_lower", "PCESVN below the latest level: second level",
        [](Scenario &s) { s.pcesvn = 10; });
    add(Tee::SgxV3, "sgx_v3_level_none", "platform below every TCB level", [](Scenario &s) { s.pcesvn = 1; });

    // QE Identity TCB levels, converged with the platform status.
    for (Tee tee : {Tee::TdxV4, Tee::SgxV3}) {
        const std::string t = tee == Tee::TdxV4 ? "tdx_v4" : "sgx_v3";
        add(tee, t + "_qe_out_of_date", "QE ISV SVN matches an OutOfDate QE Identity level",
            [](Scenario &s) { s.qe_isvsvn = 5; });
        add(tee, t + "_qe_revoked", "QE ISV SVN matches a Revoked QE Identity level",
            [](Scenario &s) { s.qe_isvsvn = 4; });
        add(tee, t + "_qe_below_all_levels", "QE ISV SVN below every QE Identity level",
            [](Scenario &s) { s.qe_isvsvn = 3; });
        add(tee, t + "_qe_out_of_date_platform_config_needed", "QE OutOfDate, platform ConfigurationNeeded",
            [](Scenario &s) { s.qe_isvsvn = 5; s.tcb_levels[0].tcbStatus = "ConfigurationNeeded"; });
        // Statuses other than UpToDate/OutOfDate/Revoked on a QE Identity level.
        for (const char *status : {"ConfigurationNeeded", "OutOfDateConfigurationNeeded", "SWHardeningNeeded"}) {
            add(tee, t + "_qe_" + status, std::string("QE ISV SVN matches a ") + status + " QE Identity level",
                [=](Scenario &s) { s.qe_levels[0].tcbStatus = status; });
        }
    }

    // TDX Module identities (TEE TCB SVN[1] = TDX Module version).
    auto module = [](uint8_t version, std::vector<TdxModuleTcbLevel> levels) {
        char id[8];
        std::snprintf(id, sizeof id, "TDX_%02X", version);
        return TdxModuleIdentity{id, std::string(96, '0'), "0000000000000000", "FFFFFFFFFFFFFFFF", std::move(levels)};
    };
    auto with_module = [&](Scenario &s, uint8_t version, uint8_t isvsvn, std::vector<TdxModuleTcbLevel> levels) {
        s.tee_tcb_svn = with(with(svns(3), 1, version), 0, isvsvn);
        s.include_module_identities = true;
        s.module_identities = {module(version, std::move(levels))};
    };
    const std::vector<TdxModuleTcbLevel> module_levels = {
        {4, "UpToDate", "2025-04-01T00:00:00Z", {}},
        {3, "OutOfDate", "2024-04-01T00:00:00Z", {"INTEL-SA-00200"}},
        {2, "Revoked", "2023-04-01T00:00:00Z", {"INTEL-SA-00201"}},
    };
    add(Tee::TdxV4, "tdx_v4_module_up_to_date", "TDX Module identity level UpToDate",
        [&](Scenario &s) { with_module(s, 1, 4, module_levels); });
    add(Tee::TdxV4, "tdx_v4_module_out_of_date", "TDX Module identity level OutOfDate",
        [&](Scenario &s) { with_module(s, 1, 3, module_levels); });
    add(Tee::TdxV4, "tdx_v4_module_revoked", "TDX Module identity level Revoked",
        [&](Scenario &s) { with_module(s, 1, 2, module_levels); });
    add(Tee::TdxV4, "tdx_v4_module_below_all_levels", "TDX Module ISV SVN below every module level",
        [&](Scenario &s) { with_module(s, 1, 1, module_levels); });
    add(Tee::TdxV4, "tdx_v4_module_identity_missing", "TDX Module version without a matching module identity",
        [&](Scenario &s) { with_module(s, 1, 4, module_levels); s.module_identities[0].id = "TDX_02"; });
    add(Tee::TdxV4, "tdx_v4_module_out_of_date_platform_config_needed", "module OutOfDate, platform ConfigurationNeeded",
        [&](Scenario &s) { with_module(s, 1, 3, module_levels); s.tcb_levels[0].tcbStatus = "ConfigurationNeeded"; });
    add(Tee::TdxV4, "tdx_v4_module_id_lowercase", "TDX Module identity id in lowercase",
        [&](Scenario &s) { with_module(s, 1, 4, module_levels); s.module_identities[0].id = "tdx_01"; });
    add(Tee::TdxV4, "tdx_v4_module_identities_absent", "TDX Module version, but no tdxModuleIdentities in TCB Info",
        [&](Scenario &s) { with_module(s, 1, 4, module_levels); s.include_module_identities = false; });
    add(Tee::TdxV4, "tdx_v4_module_configuration_needed", "TDX Module identity level ConfigurationNeeded",
        [&](Scenario &s) {
            with_module(s, 1, 4, module_levels);
            s.module_identities[0].tcbLevels[0].tcbStatus = "ConfigurationNeeded";
        });
    add(Tee::TdxV4, "tdx_v4_mrsigner_seam_mismatch", "MRSIGNERSEAM differs from TCB Info tdxModule",
        [](Scenario &s) { s.mrsigner_seam[0] = 0x01; });
    add(Tee::TdxV4, "tdx_v4_seam_attributes_nonzero", "SEAMATTRIBUTES not all-zero",
        [](Scenario &s) { s.seam_attributes[0] = 0x01; });

    // TD Report 1.5: TD relaunch check (TEE TCB SVN2 = TCB after a TD-preserving update).
    add(Tee::TdxV5Tdx15, "tdx_v5_up_to_date", "TD Report 1.5, launched and current TCB up to date");
    add(Tee::TdxV5Tdx15, "tdx_v5_relaunch_advised", "launched at an old TDX TCB, current TCB up to date",
        [](Scenario &s) { s.tee_tcb_svn = with(tdx_svns(3), 2, 2); s.tee_tcb_svn2 = tdx_svns(3); });
    add(Tee::TdxV5Tdx15, "tdx_v5_relaunch_still_out_of_date", "launched and current TCB both old",
        [](Scenario &s) { s.tee_tcb_svn = with(tdx_svns(3), 2, 2); s.tee_tcb_svn2 = with(tdx_svns(3), 2, 2); });
    add(Tee::TdxV5Tdx15, "tdx_v5_relaunch_advised_config_needed", "relaunch advised, latest level ConfigurationNeeded",
        [](Scenario &s) {
            s.tee_tcb_svn = with(tdx_svns(3), 2, 2);
            s.tee_tcb_svn2 = tdx_svns(3);
            s.tcb_levels[0].tcbStatus = "ConfigurationNeeded";
            s.tcb_levels[1].tcbStatus = "OutOfDateConfigurationNeeded";
        });
    add(Tee::TdxV5Tdx15, "tdx_v5_relaunch_advised_via_module", "relaunch decided by the TDX Module identity",
        [&](Scenario &s) {
            with_module(s, 1, 3, module_levels);
            s.tee_tcb_svn2 = with(with(svns(3), 1, 1), 0, 4);
        });

    add(Tee::TdxV5Tdx15, "tdx_v5_relaunch_qe_out_of_date", "launched at an old TDX TCB, current TCB up to date, QE OutOfDate",
        [](Scenario &s) { s.tee_tcb_svn = with(tdx_svns(3), 2, 2); s.tee_tcb_svn2 = tdx_svns(3); s.qe_isvsvn = 5; });
    add(Tee::TdxV5Tdx15, "tdx_v5_relaunch_current_not_supported", "current TCB below every TCB level",
        [](Scenario &s) { s.tee_tcb_svn2 = with(tdx_svns(3), 2, 1); });
    add(Tee::TdxV5Tdx15, "tdx_v5_relaunch_current_module_missing", "current TCB on a TDX Module version without an identity",
        [&](Scenario &s) {
            with_module(s, 1, 3, module_levels);
            s.tee_tcb_svn2 = with(with(svns(3), 1, 2), 0, 4);
        });

    // Advisory IDs from platform, QE and TDX Module levels.
    add(Tee::TdxV4, "tdx_v4_advisories_merged", "advisory IDs from all matched levels",
        [&](Scenario &s) {
            with_module(s, 1, 3, module_levels);
            s.qe_isvsvn = 5;
            s.cpusvn = with(svns(5), 7, 4);
            s.tcb_levels[1].advisoryIds = {"INTEL-SA-00300", "INTEL-SA-00001"};
        });

    // TCB evaluation data numbers and dates.
    add(Tee::TdxV4, "tdx_v4_eval_num_qe_lower", "QE Identity has the lower TCB evaluation data number",
        [](Scenario &s) { s.qe_eval_num = 9; });
    add(Tee::TdxV4, "tdx_v4_eval_num_tcb_lower", "TCB Info has the lower TCB evaluation data number",
        [](Scenario &s) { s.tcb_eval_num = 8; });
    add(Tee::TdxV4, "tdx_v4_tcb_date_qe_earlier", "QE TCB level date earlier than the platform level",
        [](Scenario &s) { s.qe_levels[0].tcbDate = "2020-01-01T00:00:00Z"; });

    // TCB type.
    add(Tee::TdxV4, "tdx_v4_tcb_type_1", "TCB Info with an unsupported tcbType", [](Scenario &s) { s.tcb_type = 1; });

    // Revocation.
    add(Tee::TdxV4, "tdx_v4_pck_revoked", "PCK leaf listed in the PCK CRL", [](Scenario &s) { s.revoke_pck = true; });
    add(Tee::TdxV4, "tdx_v4_pck_ca_revoked", "PCK CA listed in the Root CA CRL",
        [](Scenario &s) { s.revoke_pck_ca = true; });
    add(Tee::SgxV3, "sgx_v3_pck_revoked", "PCK leaf listed in the PCK CRL", [](Scenario &s) { s.revoke_pck = true; });
    add(Tee::TdxV4, "tdx_v4_tcb_signing_revoked", "TCB Signing certificate listed in the Root CA CRL",
        [](Scenario &s) { s.revoke_tcb_signing = true; });
    add(Tee::SgxV3, "sgx_v3_tcb_signing_revoked", "TCB Signing certificate listed in the Root CA CRL",
        [](Scenario &s) { s.revoke_tcb_signing = true; });

    // Expiry: checked after every certificate and collateral has expired.
    add(Tee::TdxV4, "tdx_v4_collateral_expired", "expiration check date after all nextUpdate/notAfter dates",
        [](Scenario &s) { s.check_date_offset = 3600L * 24 * 365 * 30; });
    add(Tee::SgxV3, "sgx_v3_collateral_expired", "expiration check date after all nextUpdate/notAfter dates",
        [](Scenario &s) { s.check_date_offset = 3600L * 24 * 365 * 30; });

    add(Tee::TdxV4, "tdx_v4_pck_crl_next_update_earliest", "PCK CRL nextUpdate before every other expiration date",
        [](Scenario &s) { s.pck_crl_next_update = 3600L * 24 * 365; });

    // ---- Quote input, PCK chain and collateral integrity ----
    using Q = std::function<void(Bytes &, const Layout &)>;
    auto quote = [&](Tee tee, const std::string &name, const std::string &description, Q mutate, bool resign = false) {
        add(tee, name, description, [=](Scenario &s) { s.mutate_quote = mutate; s.resign_quote = resign; });
    };
    for (Tee tee : {Tee::TdxV4, Tee::SgxV3}) {
        const std::string t = tee == Tee::TdxV4 ? "tdx_v4" : "sgx_v3";

        // Quote structure.
        quote(tee, t + "_quote_truncated", "quote one byte short", [](Bytes &q, const Layout &) { q.pop_back(); });
        quote(tee, t + "_quote_trailing_byte", "one byte after the quote", [](Bytes &q, const Layout &) { q.push_back(0); });
        quote(tee, t + "_header_version_unsupported", "header version 6, quote re-signed",
              [](Bytes &q, const Layout &) { put16(q, 0, 6); }, true);
        quote(tee, t + "_header_att_key_type_p384", "attestation key type ECDSA P-384, quote re-signed",
              [](Bytes &q, const Layout &) { put16(q, 2, 3); }, true);
        quote(tee, t + "_header_qe_vendor_id_unknown", "QE vendor ID not Intel's, quote re-signed",
              [](Bytes &q, const Layout &) { flip(q, 12); }, true);
        quote(tee, t + "_auth_data_size_short", "authentication data size one byte short",
              [](Bytes &q, const Layout &l) { put32(q, l.signed_end, get32(q, l.signed_end) - 1); });
        quote(tee, t + "_auth_data_size_long", "authentication data size one byte long",
              [](Bytes &q, const Layout &l) { put32(q, l.signed_end, get32(q, l.signed_end) + 1); });
        quote(tee, t + "_pck_cert_data_type_1", "PCK certification data type 1 (PPID in clear text)",
              [](Bytes &q, const Layout &l) { put16(q, l.pck_cert, 1); });
        quote(tee, t + "_pck_cert_data_size_long", "PCK certification data size beyond the quote",
              [](Bytes &q, const Layout &l) { put32(q, l.pck_cert + 2, get32(q, l.pck_cert + 2) + 1); });

        // Signatures and the QE Report.
        quote(tee, t + "_quote_signature_invalid", "quote signature modified",
              [](Bytes &q, const Layout &l) { flip(q, l.signature + 10); });
        quote(tee, t + "_attestation_key_not_on_curve", "attestation key not a P-256 point",
              [](Bytes &q, const Layout &l) { std::fill_n(q.begin() + l.attest_key, 64, 0xff); });
        quote(tee, t + "_qe_report_signature_invalid", "QE Report signature modified",
              [](Bytes &q, const Layout &l) { flip(q, l.qe_report_sig + 10); });
        quote(tee, t + "_qe_report_modified", "QE Report modified after signing",
              [](Bytes &q, const Layout &l) { flip(q, l.qe_report + 256); });
        add(tee, t + "_qe_report_data_mismatch", "QE Report ReportData doesn't bind the attestation key",
            [](Scenario &s) { s.qe_report_data_mismatch = true; });

        // PCK certificate chain.
        add(tee, t + "_pck_chain_rogue_root", "PCK chain under another root with the same names",
            [](Scenario &s) { s.pck_chain = Scenario::PckChain::RogueRoot; });
        add(tee, t + "_pck_chain_rogue_issuer_key", "PCK leaf signed by another key than the PCK CA's",
            [](Scenario &s) { s.pck_chain = Scenario::PckChain::RogueIssuerKey; });
        add(tee, t + "_pck_chain_no_root", "PCK chain without the root CA certificate",
            [](Scenario &s) { s.pck_chain = Scenario::PckChain::NoRoot; });
        add(tee, t + "_pck_cert_expired", "PCK leaf certificate expired",
            [](Scenario &s) { s.pck_not_after = -3600; });

        // QE Report against QE Identity.
        add(tee, t + "_qe_identity_mrsigner_mismatch", "QE Identity MRSIGNER differs from the QE Report's",
            [](Scenario &s) { s.mutate_qe_identity = [](EnclaveIdentityVectorModel &i) { i.mrsigner[0] ^= 0x01; }; });
        add(tee, t + "_qe_identity_isvprodid_mismatch", "QE Identity ISVPRODID differs from the QE Report's",
            [](Scenario &s) { s.mutate_qe_identity = [](EnclaveIdentityVectorModel &i) { i.isvprodid += 1; }; });
        add(tee, t + "_qe_identity_miscselect_mismatch", "QE Identity MISCSELECT differs in a masked bit",
            [](Scenario &s) { s.mutate_qe_identity = [](EnclaveIdentityVectorModel &i) { i.miscselect[3] ^= 0x01; }; });
        add(tee, t + "_qe_identity_attributes_mismatch", "QE Identity ATTRIBUTES differ in a masked bit",
            [](Scenario &s) { s.mutate_qe_identity = [](EnclaveIdentityVectorModel &i) { i.attributes[1] ^= 0x01; }; });

        // TCB Info against the PCK certificate, and the TEE.
        add(tee, t + "_tcb_info_fmspc_mismatch", "TCB Info for another FMSPC",
            [](Scenario &s) { s.tcb_fmspc = "00906EA10001"; });
        add(tee, t + "_tcb_info_pce_id_mismatch", "TCB Info for another PCEID",
            [](Scenario &s) { s.tcb_pce_id = "0001"; });
        add(tee, t + "_collateral_tee_mismatch", "TCB Info and QE Identity for the other TEE",
            [=](Scenario &s) { s.collateral_tee = tee == Tee::TdxV4 ? Tee::SgxV3 : Tee::TdxV4; });

        // Collateral signatures and issuers.
        add(tee, t + "_tcb_info_signature_invalid", "TCB Info signature modified",
            [](Scenario &s) { s.mutate_tcb_info = flip_json_signature; });
        add(tee, t + "_qe_identity_signature_invalid", "QE Identity signature modified",
            [](Scenario &s) { s.mutate_qe_identity_json = flip_json_signature; });
        add(tee, t + "_tcb_info_rogue_signer", "TCB Info signed under another root with the same names",
            [](Scenario &s) { s.rogue_tcb_info_signer = true; });
        add(tee, t + "_qe_identity_rogue_signer", "QE Identity signed under another root with the same names",
            [](Scenario &s) { s.rogue_qe_identity_signer = true; });
        add(tee, t + "_pck_crl_signature_invalid", "PCK CRL signature modified",
            [](Scenario &s) { s.mutate_pck_crl = [](Bytes &crl) { flip(crl, crl.size() - 1); }; });
        add(tee, t + "_pck_crl_rogue_issuer", "PCK CRL issued under another root with the same names",
            [](Scenario &s) { s.pck_crl_by_rogue_ca = true; });
        add(tee, t + "_root_ca_crl_issued_by_pck_ca", "Root CA CRL issued by the PCK CA",
            [](Scenario &s) { s.root_ca_crl_by_pck_ca = true; });

        // Single expired collateral items.
        add(tee, t + "_tcb_info_expired", "TCB Info nextUpdate passed",
            [](Scenario &s) { s.tcb_info_next_update = "2025-06-01T00:00:00Z"; });
        add(tee, t + "_qe_identity_expired", "QE Identity nextUpdate passed",
            [](Scenario &s) { s.qe_identity_next_update = "2025-06-01T00:00:00Z"; });
        add(tee, t + "_pck_crl_expired", "PCK CRL nextUpdate passed",
            [](Scenario &s) { s.pck_crl_this_update = -7200; s.pck_crl_next_update = -3600; });
        add(tee, t + "_pck_crl_not_yet_valid", "PCK CRL thisUpdate in the future",
            [](Scenario &s) { s.pck_crl_this_update = 3600; });
        add(tee, t + "_pck_cert_not_yet_valid", "PCK leaf certificate notBefore in the future",
            [](Scenario &s) { s.pck_not_before = 3600; });
        add(tee, t + "_tcb_info_not_yet_valid", "TCB Info issueDate in the future",
            [](Scenario &s) { s.tcb_info_issue_date = "2040-01-01T00:00:00Z"; });
    }
    quote(Tee::TdxV4, "tdx_v4_header_tee_type_unknown", "header TEE type neither SGX nor TDX, quote re-signed",
          [](Bytes &q, const Layout &) { put32(q, 4, 0x12); }, true);
    quote(Tee::TdxV4, "tdx_v4_outer_cert_data_type_5", "certification data type 5 instead of 6 (QE Report)",
          [](Bytes &q, const Layout &l) { put16(q, l.outer_cert, 5); });
    quote(Tee::TdxV5Tdx15, "tdx_v5_body_size_mismatch", "v5 body size 584 for a TD Report 1.5 body, quote re-signed",
          [](Bytes &q, const Layout &) { put32(q, 50, 584); }, true);
    quote(Tee::TdxV5Tdx15, "tdx_v5_body_type_tdx10", "v5 body type TD Report 1.0 with a 1.5 body, quote re-signed",
          [](Bytes &q, const Layout &) { put16(q, 48, 2); }, true);
    quote(Tee::TdxV5Tdx15, "tdx_v5_body_type_unknown", "v5 body type 9, quote re-signed",
          [](Bytes &q, const Layout &) { put16(q, 48, 9); }, true);

    // PCK Platform CA path: multi-package platforms.
    for (Tee tee : {Tee::TdxV4, Tee::SgxV3}) {
        const std::string t = (tee == Tee::TdxV4 ? "tdx_v4" : "sgx_v3") + std::string("_pck_platform_ca");
        auto platform = [=](Scenario &s) { s.platform_ca = true; s.sgx_type = 1; };
        auto with_platform = [=](std::function<void(Scenario &)> change) {
            return [=](Scenario &s) { platform(s); change(s); };
        };
        add(tee, t + "_up_to_date", "PCK certificate issued by the PCK Platform CA", platform);
        add(tee, t + "_flags_all_set", "Platform CA PCK certificate, every configuration flag set",
            with_platform([](Scenario &s) { s.dynamic_platform = s.cached_keys = s.smt_enabled = true; }));
        add(tee, t + "_no_configuration", "Platform CA PCK certificate without the configuration sequence",
            with_platform([](Scenario &s) { s.dynamic_platform = s.cached_keys = s.smt_enabled = false; }));
        add(tee, t + "_sgx_type_2", "Platform CA PCK certificate, SGX type Scalable with Integrity",
            with_platform([](Scenario &s) { s.sgx_type = 2; }));
        add(tee, t + "_ber_boolean", "Platform CA PCK certificate, configuration flags BER-encoded (TRUE as 0x01)",
            with_platform([](Scenario &s) { s.ber_booleans = true; }));
        add(tee, t + "_unexpected_extension", "Platform CA PCK certificate with an unknown SGX extension field",
            with_platform([](Scenario &s) { s.unexpected_extension = true; }));
        add(tee, t + "_pck_revoked", "Platform CA PCK certificate listed in the PCK CRL",
            with_platform([](Scenario &s) { s.revoke_pck = true; }));
        add(tee, t + "_ca_revoked", "PCK Platform CA listed in the Root CA CRL",
            with_platform([](Scenario &s) { s.revoke_pck_ca = true; }));
        add(tee, t + "_pck_crl_signature_invalid", "Platform CA PCK CRL signature modified",
            with_platform([](Scenario &s) { s.mutate_pck_crl = [](Bytes &crl) { flip(crl, crl.size() - 1); }; }));
        add(tee, t + "_pck_crl_from_processor_ca", "Platform CA PCK certificate, PCK CRL from the Processor CA",
            with_platform([](Scenario &s) { s.pck_crl_from_other_ca = true; }));
        add(tee, t + "_pck_crl_rogue_issuer", "Platform CA PCK CRL issued under another root with the same names",
            with_platform([](Scenario &s) { s.pck_crl_by_rogue_ca = true; }));
    }
    add(Tee::TdxV4, "tdx_v4_pck_crl_from_platform_ca", "Processor CA PCK certificate, PCK CRL from the Platform CA",
        [](Scenario &s) { s.pck_crl_from_other_ca = true; });
    add(Tee::TdxV4, "tdx_v4_pck_unexpected_extension", "Processor CA PCK certificate with an unknown SGX extension field",
        [](Scenario &s) { s.unexpected_extension = true; });

    // SGX quote v4.
    add(Tee::SgxV4, "sgx_v4_up_to_date", "SGX quote v4, up to date");
    add(Tee::SgxV4, "sgx_v4_out_of_date", "SGX quote v4, second TCB level",
        [](Scenario &s) { s.cpusvn = with(svns(5), 3, 4); });

    return all;
}

}  // namespace

// `true` if `name` contains any of the comma-separated substrings in `filter`
// (or `filter` is empty).
bool selected(const std::string &name, const std::string &filter)
{
    if (filter.empty()) return true;
    size_t start = 0;
    while (start <= filter.size()) {
        const size_t end = std::min(filter.find(',', start), filter.size());
        if (end > start && name.find(filter.substr(start, end - start)) != std::string::npos) return true;
        start = end + 1;
    }
    return false;
}

int main(int argc, char **argv)
{
    if (argc != 2 && argc != 3) {
        std::cerr << "usage: " << argv[0] << " <output directory> [scenario name substring]\n";
        return 2;
    }
    const std::string only = argc == 3 ? argv[2] : "";
    const std::string out_dir = argv[1];
    mkdir(out_dir.c_str(), 0755);

    Pki pki;
    Pki rogue;  // same names, different keys
    std::string manifest = "[\n";
    bool first = true;
    for (const Scenario &s : scenarios()) {
        if (!selected(s.name, only)) continue;
        if (!first) manifest += ",\n";
        manifest += generate(pki, rogue, s, out_dir);
        first = false;
    }
    manifest += "\n]\n";
    write_file(out_dir + "/manifest.json", manifest);
    write_file(out_dir + "/root_ca.pem", pki.pem(pki.root));
    return 0;
}
