import LeanVerify.Transitions
namespace LeanVerify
def qmoosa_pqc_mldsa_protocolSupplySafe (st : ContractState) : Prop :=
  st.totalSupply <= qmoosa_pqc_mldsa_protocolMaxCap ∧ st.senderBalance <= st.totalSupply
end LeanVerify
