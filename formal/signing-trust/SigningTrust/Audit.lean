/-
  SigningTrust.Audit: every headline result and the axioms it rests on.
  `lake build` prints one `#print axioms` line per theorem; each must list
  only Lean's core axioms (propext, Quot.sound, Classical.choice).
  `sorryAx` or `Lean.ofReduceBool` in any line is a failure.
-/
import SigningTrust.Counterexamples
import SigningTrust.RsaChains

namespace SigningTrust

-- RFC 5280 path validation and the signing profile
#print axioms x509VerifyReq_iff
#print axioms x509Verify_never_ca_leaf
#print axioms x509VerifyReq_never_ca_leaf
#print axioms x509VerifyReq_leaf_signs
#print axioms ct_ok_iff
#print axioms x509VerifyCT_iff
#print axioms x509VerifyCT_uncovered
#print axioms x509VerifyCT_signing_leaf
-- RFC 3161 / 5816 and the verify time
#print axioms tspVerify_returns_genTime
#print axioms tspVerify_now_irrelevant
#print axioms tspVerifyReq_iff
#print axioms dsseCertOk_now_irrelevant
#print axioms dsseCertOk_at_genTime
#print axioms reissue_keeps_verifying
-- the code at the pin: what holds and what is refuted
#print axioms ca_leaf_refused
#print axioms leaf_without_digitalSignature_refused
#print axioms token_without_ess_refused
#print axioms token_ess_naming_other_cert_refused
#print axioms go_refuses_more_on_anchor
#print axioms leaf_pinning_breaks_reissue

-- how the RSA floor combines the links of the returned chains
#print axioms RsaChains.no_chain_admits_nothing
#print axioms RsaChains.firstRefused_none_iff
#print axioms RsaChains.admitted_iff
#print axioms RsaChains.refused_means_every_chain_refuses
#print axioms RsaChains.non_rsa_never_refused
#print axioms RsaChains.floor_boundary
#print axioms RsaChains.good_chain_admits
#print axioms RsaChains.witness

end SigningTrust
