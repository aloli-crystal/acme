require "../spec_helper"

# Mémoire résidente maximale du processus, en Kio.
private def peak_memory : Int64
  LibC.getrusage(LibC::RUSAGE_SELF, out usage)
  {% if flag?(:darwin) %}
    usage.ru_maxrss.to_i64 // 1024
  {% else %}
    usage.ru_maxrss.to_i64
  {% end %}
end

# Augmentation du pic, après un échauffement qui met le ramasse-miettes et
# l'allocateur en régime stable.
private def growth(rounds : Int32, &) : Int64
  2_000.times { yield }
  GC.collect
  before = peak_memory
  rounds.times { yield }
  GC.collect
  peak_memory - before
end

# Le plus petit objet en jeu (la pile d'extensions d'une CSR) occupe une
# soixantaine d'octets : en oublier un par tour coûterait plus de 2 Mio sur
# 40 000 tours. Les clés et les contextes en occupent bien plus.
private LIMIT = 2048

private def rejected(code : String, pem : String) : Nil
  expect_acme_error(code) { Acme::Crypto::Key.from_pem(pem) }
end

describe "mémoire" do
  it "reste stable sur des milliers de clés" do
    growth(10_000) { Acme::Crypto::Key.from_pem(Acme::Crypto::Key.generate.to_pem) }.should be < LIMIT
  end

  it "reste stable sur des milliers de CSR" do
    key = Acme::Crypto::Key.generate
    growth(40_000) { Acme::Crypto.csr(key, ["example.net"]) }.should be < LIMIT
  end

  it "reste stable sur des milliers de signatures" do
    key = Acme::Crypto::Key.generate
    growth(40_000) { key.sign("test".to_slice) }.should be < LIMIT
  end

  it "reste stable quand les opérations échouent" do
    other_curve = OpenSSLCli.run!(["ecparam", "-name", "secp256k1", "-genkey"])
    growth(10_000) do
      rejected("invalidKey", "pas une clé")
      rejected("unsupportedKey", other_curve)
      expect_acme_error("cryptoFailure") { Acme::Crypto::P256Key.raw_signature(Bytes[0x30]) }
    end.should be < LIMIT
  end
end
