# qvl-vectorgen

Generates DCAP quote verification test vectors with the Intel DCAP QVL's own
test generators (`CommonTestUtils`), and labels each one with what the QVL
reference implementation returns for it. The vectors are committed in
[`test_data/qvl-vectors`](../../test_data/qvl-vectors). The
`intel_dcap::verify::qvl_vectors` test replays them through the Rust DCAP
verifier's staged API and compares the result field by field with the QVL's,
so CI needs no C++ toolchain or QVL.

Every vector is a quote and its complete collateral under a test PKI, with the
same structure as Intel's:
- a root CA, the PCK Processor CA, a TCB Signing certificate and a PCK leaf
  certificate with the SGX extension;
- the PCK chain embedded in the quote (certification data type 5);
- both CRLs, as raw DER;
- a signed TCB Info v3 and QE Identity v2.

The verdict comes from `qvl_core_verify_quote()`, the QvE logic that QVL 1.28
moved into `qvl_core/`. It takes the root public key from the caller, so it can
verify quotes under a test PKI without a QvE or a QPL.

## Building and regenerating

Requires a QVL checkout (1.28 or later,
<https://github.com/intel/confidential-computing.tee.dcap.qvl>), CMake, a C++17
compiler, OpenSSL and the SGX DCAP headers (`libsgx-headers`).

```bash
cmake -S deps/verifier/tools/qvl-vectorgen -B /tmp/qvl-vectorgen-build -G Ninja \
    -DQVL_SRC=/path/to/confidential-computing.tee.dcap.qvl
ninja -C /tmp/qvl-vectorgen-build
/tmp/qvl-vectorgen-build/qvl-vectorgen /tmp/qvl-vectors
# Replace deps/verifier/test_data/qvl-vectors with the generated directory.
```

QVL 1.28 fills supplemental data minor version 6 fields that the released SGX
headers don't declare yet. The CMake build appends them to a generated copy of
`sgx_qve_header.h` if they're missing.

Every run creates a fresh PKI. Certificates and CRLs are issued at generation
time and valid for 20 years. Each vector is checked as of right after its
collateral was generated: the QVL reports a CRL that isn't valid yet as
expired, so a check date taken before generation would make some vectors
expired. Each vector records the date it was checked at
(`expiration_check_date`), and the Rust test checks it at that date, so the
vectors don't go stale.

A second argument selects scenarios by name: a comma-separated list of
substrings, e.g. `qvl-vectorgen /tmp/out _pck_crl_,sgx_v4`.

## Output

- `root_ca.pem`: the test root CA, which the Rust test uses as its trust anchor.
- `manifest.json`: per vector, its name, description and TEE, the expiration
  check date, and the QVL verdict:
  - `quote3_error`;
  - `verification_result`;
  - `collateral_expiration_status`;
  - the supplemental data.
- `<vector>/`:
  - `quote.dat`;
  - `root_ca_crl.der`, `pck_crl.der`, `pck_crl_issuer_chain.pem`;
  - `tcb_info.json`, `tcb_info_issuer_chain.pem`;
  - `qe_identity.json`, `qe_identity_issuer_chain.pem`.

## Scenarios

| Group | Vectors |
|---|---|
| Platform TCB level status | every TCB Info status, TDX v4 and SGX v3 |
| TCB level matching | an SGX component, PCESVN or TDX component below the latest level; below every level; above the latest level |
| QE Identity | OutOfDate, Revoked, below every level, OutOfDate with platform ConfigurationNeeded; unsupported statuses (ConfigurationNeeded, OutOfDateConfigurationNeeded, SWHardeningNeeded) |
| TDX Module | Identity level UpToDate/OutOfDate/Revoked/unsupported status; ISV SVN below every level; Identity missing, absent or with a lowercase id; MRSIGNERSEAM and SEAMATTRIBUTES mismatches |
| TD relaunch (TD Report 1.5) | relaunch advised (also with ConfigurationNeeded, and decided by the TDX Module); still OutOfDate; QE OutOfDate; current TCB below every level or on a TDX Module version without an Identity |
| Advisory IDs, dates and evaluation numbers | advisories merged from platform, QE and TDX Module levels; lower QE or TCB Info evaluation number; QE TCB date earlier than the platform's |
| TCB Info | unsupported `tcbType` |
| Revocation | PCK leaf, PCK CA or TCB Signing certificate revoked |
| Expiry | every collateral expired; PCK leaf, TCB Info, QE Identity or PCK CRL expired alone; PCK CRL `nextUpdate` earliest; PCK leaf, TCB Info or PCK CRL not valid yet |
| Quote formats | SGX v3, SGX v4, TDX v4, TDX v5 (TD Report 1.5) |

The following input groups are generated for TDX v4 and SGX v3, unless noted
otherwise. Mutations that leave the quote signature valid re-sign the quote,
so only the mutated field is wrong.

| Group | Vectors |
|---|---|
| Quote structure | one byte short; a trailing byte; unsupported header version, attestation key type or TEE type (TDX); a QE vendor ID that isn't Intel's; authentication data size one byte short or long; PCK certification data type 1, or a size beyond the quote; certification data type 5 instead of 6 (TDX); v5 body size, type 2 with a 1.5 body, or an unknown type |
| Signatures and the QE Report | quote signature; attestation key not on the curve; QE Report signature; QE Report modified after signing; ReportData that doesn't bind the attestation key |
| PCK chain | under another root with the same names; leaf signed by another key; without the root certificate |
| QE Report against QE Identity | MRSIGNER, ISVPRODID, MISCSELECT or ATTRIBUTES mismatch |
| TCB Info against the quote | another FMSPC or PCEID; TCB Info and QE Identity for the other TEE |
| Collateral integrity | TCB Info, QE Identity or PCK CRL signature modified; TCB Info, QE Identity or PCK CRL issued under another root with the same names; Root CA CRL issued by the PCK CA |
| PCK Platform CA | PCK certificate issued by the Platform CA; every configuration flag set; no Configuration; SGX type 2; flags BER-encoded; an unknown SGX extension field (also under the Processor CA); PCK certificate or Platform CA revoked; Platform CA PCK CRL signature modified, from the Processor CA (and the reverse), or under another root |

QVL's certificate generator encodes the configuration flags' BOOLEAN TRUE as
`0x01`, which is valid BER but not DER. Intel's certificates use DER's `0xFF`.
The generator rewrites the flags to DER and re-signs the PCK certificate,
except in the `*_ber_boolean` vectors.

## What the Rust test compares

For every vector, the test compares these fields:
- `quote3_error`, mapped from the error the Rust verifier returns, following
  the QVL's own status-to-`quote3_error_t` mapping;
- the TCB status as `verification_result`;
- the collateral expiration status.

Some vectors get a different `quote3_error_t`, and the test lists each of
them in `KNOWN_DIFFERENCES` with the reason:
- **Most both reject.** The QVL's code comes from an internal status the Rust
  verifier doesn't tell apart, often one without a `quote3_error_t` of its
  own, which the QVL reports as `SGX_QL_ERROR_UNEXPECTED`.
- **The rest are deliberate differences:** the Rust verifier rejects what the
  QVL accepts.

An entry only applies to exactly the listed codes, and the test fails if one
no longer occurs.

When the QVL fills in supplemental data, the test also compares:
- `tcb_level_date_tag`, `tcb_eval_ref_num` and `sa_list`;
- `pck_crl_num` and `root_ca_crl_num`;
- `earliest_issue_date`, `latest_issue_date` and `earliest_expiration_date`;
- `root_key_id`;
- `tcb_status_current`, `tcb_date_current` and `sa_list_current`;
- the platform, from the PCK certificate: `pck_ppid`, `tcb_cpusvn`,
  `tcb_pce_isvsvn`, `sgx_type`, `platform_instance_id`, and the
  `dynamic_platform`, `cached_keys` and `smt_enabled` flags.

## Certificate and CRL coverage

The certificates and CRLs in the hierarchy of the Intel SGX PCK Certificate and
CRL Profile Specification (1.5, §1.2). For each one, the table lists what it's
checked against, where the Rust verifier checks it, and what tests that check.
Under RFC 5280, a certificate is checked against its issuer's CRL. So the Root
CA CRL covers every certificate the Root CA issues: both PCK CAs and the TCB
Signing certificate.

| Item | Issued by | Checked against | Where | Tested by |
|---|---|---|---|---|
| Root CA certificate | itself | the trust anchor's key, never its own | every chain | `*_pck_chain_rogue_root`, `*_tcb_info_rogue_signer`, `*_qe_identity_rogue_signer`, `*_pck_crl_rogue_issuer`; `authenticated_quote_is_anchored_at_trust_anchor` |
| PCK Processor CA certificate, in the quote | Root CA | Root CA CRL | `AuthenticatedQuote::check_revocation` | `tdx_v4_pck_ca_revoked`; `root_ca_crl_revokes_listed_intermediate` |
| PCK Platform CA certificate, in the quote | Root CA | Root CA CRL | `AuthenticatedQuote::check_revocation` | `*_pck_platform_ca_ca_revoked` |
| PCK CA certificate, in the PCK CRL issuer chain | Root CA | Root CA CRL; the QVL only checks its signature | `PckRevocation::verify` | `*_pck_crl_rogue_issuer`; `pck_crl_issuer_chain_must_be_a_pck_ca`, `pck_crl_issuer_ca_is_checked_against_root_ca_crl` |
| TCB Signing certificate, for TCB Info and QE Identity | Root CA | Root CA CRL | `Endorsements::verify` | `*_tcb_signing_revoked`; `endorsements_reject_revoked_tcb_signing_cert` |
| PCK certificate, under the Processor CA | PCK Processor CA | PCK Processor CA CRL | `AuthenticatedQuote::check_revocation` | `*_pck_revoked`; `pck_crl_revokes_listed_leaf` |
| PCK certificate, under the Platform CA | PCK Platform CA | PCK Platform CA CRL | `AuthenticatedQuote::check_revocation` | `*_pck_platform_ca_pck_revoked` |
| Root CA CRL | Root CA | the trust anchor's key | `RootOfTrust::verify` | `*_root_ca_crl_issued_by_pck_ca`; `root_ca_crl_must_be_issued_by_trust_anchor` |
| PCK Processor CA CRL | PCK Processor CA | its issuer chain, under the trust anchor; must come from the quote's PCK CA | `PckRevocation::verify`, `AuthenticatedQuote::check_revocation` | `*_pck_crl_signature_invalid`, `*_pck_crl_rogue_issuer`; `pck_crl_must_come_from_the_quotes_pck_ca` |
| PCK Platform CA CRL | PCK Platform CA | the same | the same | `*_pck_platform_ca_pck_crl_signature_invalid`, `*_pck_platform_ca_pck_crl_from_processor_ca`, `*_pck_platform_ca_pck_crl_rogue_issuer` |

Vectors are written as `*_name` for their TDX v4 and SGX v3 variants. The other
names are unit tests in `intel_dcap::verify`.

Every check in the table has a vector. Accepting the real Platform CA quotes
with Intel PCS collateral is still tested only by `dcap_verify_*`. Those tests
need the network and are `#[ignore]`d, so CI doesn't run them.

## Differences from the QVL

Together, these define the functional delta. Most of the deliberate
differences come from replaying the QVL's AttestationLibrary integration tests
against the Rust verifier, and the vectors don't exercise them.

### Deliberate

- **Unknown fields at the end of the PCK certificate's SGX extension are
  ignored.** This covers elements after the ones the PCK Certificate and CRL
  Profile Specification (Appendix A) defines, at the end of the extension or
  of its TCB or Configuration list. The QVL rejects such a certificate
  (`SGX_QL_PCK_CERT_CHAIN_ERROR`); the Rust verifier ignores the extra elements
  (`*_pck_platform_ca_unexpected_extension`).
  - **No attack surface.** The PCK CA's signature covers the whole certificate,
    and the extension is only parsed after the PCK chain is validated, so only
    Intel can issue such a certificate.
  - **The trade-off is a future format.** If Intel added a field, for example a
    Configuration flag, the Rust verifier would accept the certificate without
    reading the new field. The QVL would reject it until updated.
  - **Known positions still fail.** An unknown element where a known field is
    expected fails to parse either way (`tdx_v4_pck_unexpected_extension`).
- **The PCK CRL's issuer CA is checked against the Root CA CRL.** The QVL
  only checks its signature. Every collateral issuer chain goes through the
  same Root CA CRL check. A revoked PCK CA fails the quote's own PCK chain
  anyway, so this only rejects earlier.
- **TCB Info v2 is rejected.** The QVL still accepts SGX TCB Info v2.
- **Issuer chains must be signer first** (signer, then root). The QVL builds
  chains from certificates in any order.
- **CRLs must be raw DER.** The QVL also accepts PEM and hex-encoded DER.
- **The SGX extension must be valid DER.** The QVL accepts non-minimal
  INTEGER encodings in the PCK certificate's SGX extension, and BOOLEAN TRUE
  encoded as `0x01` (`*_pck_platform_ca_ber_boolean`).
- **TCB Info and QE Identity signatures are verified over the signed bytes as
  received.** The QVL verifies them over its compact re-serialisation of the
  parsed JSON. That only differs for non-compact JSON, which Intel PCS doesn't
  serve.
- **The PCK chain must be in the quote** (certification data type 5). The QVL
  engine also takes quotes with other certification data types and the PCK
  certificate passed separately.

### Error codes

Both reject, with a different `quote3_error_t` (`KNOWN_DIFFERENCES`):

| Vectors | Rust verifier | QVL |
|---|---|---|
| PCK certification data type 1 | `QUOTE_FORMAT_UNSUPPORTED` | `QUOTE_CERTIFICATION_DATA_UNSUPPORTED` |
| Attestation key not on the curve | `RESULT_INVALID_SIGNATURE` | `ERROR_UNEXPECTED` |
| PCK leaf signed by another key | `PCK_CERT_CHAIN_ERROR` | `ERROR_UNEXPECTED` |
| Root CA CRL issued by the PCK CA | `RESULT_INVALID_SIGNATURE` | `ERROR_UNEXPECTED` |
| TCB Info or QE Identity under another root | `TCBINFO_CHAIN_ERROR`, `QEIDENTITY_CHAIN_ERROR` | `RESULT_INVALID_SIGNATURE` |

### Not comparable

- **QVL outputs on errors.** On errors, the QVL leaves `verification_result`
  at `UNSPECIFIED` and the collateral expiration status at 1. The test compares
  both only on `SGX_QL_SUCCESS`.
- **QVL engine-only API variants.** These are verifying without QE Identity,
  quotes without an embedded PCK chain, and the 450-byte advisory ID buffer,
  which truncates long lists.
- **Supplemental data the Rust verifier doesn't produce:**
  - `qe_iden_status`;
  - `qe_iden_tcb_level_date_tag` and `qe_iden_tcb_eval_ref_num`;
  - the `qe_iden_*` issue and expiration dates;
  - `platform_tcb_level_date_tag`;
  - the minor version 6 (Mig TD) fields.

- **The `dynamic_platform` and `cached_keys` flags when false.** The QVL only
  ever sets these two to TRUE, so a false flag stays `PCK_FLAG_UNDEFINED`;
  `smt_enabled` is set either way. The test compares a false flag from the
  Rust verifier as UNDEFINED. Trustee's claims are `flag == TRUE` for both
  verifiers, so they're the same.

### Not supported by the Rust verifier

- Quote v5 with an SGX body (type 1).
- A `tee_verify_quote()`-compatible API. The `quote3_error_t` mapping above
  exists only in the test.
