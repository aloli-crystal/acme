require "../spec_helper"

# Octets alloués par `malloc` et pas encore libérés. libcrypto s'en sert, mais pas
# Crystal, dont les objets vivent dans le tas du ramasse-miettes : la mesure ne
# voit donc que les oublis cherchés.
{% if flag?(:darwin) %}
  lib LibC
    struct MallocStatistics
      blocks_in_use : UInt
      size_in_use : SizeT
      max_size_in_use : SizeT
      size_allocated : SizeT
    end

    fun malloc_zone_statistics(zone : Void*, stats : MallocStatistics*)
  end

  private def native_memory : Int64
    LibC.malloc_zone_statistics(nil, out stats)
    stats.size_in_use.to_i64
  end

  private ROUNDS = 5_000
  private LIMIT  = 64 * 1024
  private LONG   = false
{% elsif flag?(:linux) && flag?(:gnu) %}
  lib LibC
    struct Mallinfo2
      arena, ordblks, smblks, hblks, hblkhd, usmblks, fsmblks, uordblks, fordblks, keepcost : SizeT
    end

    # glibc 2.33 ou plus récente.
    fun mallinfo2 : Mallinfo2
  end

  private def native_memory : Int64
    LibC.mallinfo2.uordblks.to_i64
  end

  private ROUNDS = 5_000
  private LIMIT  = 64 * 1024
  private LONG   = false
{% else %}
  # Faute de mieux, le pic de mémoire résidente, bien moins précis : il faut tant
  # de tours pour qu'un oubli dépasse le bruit que ces tests, longs de plusieurs
  # minutes, ne tournent que si ACME_LONG_SPECS est définie.
  private def native_memory : Int64
    LibC.getrusage(LibC::RUSAGE_SELF, out usage)
    usage.ru_maxrss.to_i64 * 1024
  end

  private ROUNDS = 200_000
  private LIMIT  = 5 * 1024 * 1024
  private LONG   = true
{% end %}

# Mémoire native gagnée en *rounds* tours. L'échauffement remplit les caches de
# libcrypto.
private def growth(rounds : Int32 = ROUNDS, &) : Int64
  pending!("définir ACME_LONG_SPECS") if LONG && !ENV["ACME_LONG_SPECS"]?
  (rounds // 5).times { yield }
  collect
  before = native_memory
  rounds.times { yield }
  collect
  native_memory - before
end

# Le ramasse-miettes est conservateur et ses finaliseurs s'exécutent après coup :
# plusieurs passages libèrent presque toutes les clés abandonnées.
private def collect : Nil
  3.times { GC.collect }
end

# Le plus petit objet en jeu, la pile d'extensions d'une CSR, occupe une
# soixantaine d'octets en deux blocs : en oublier un par tour coûte cinq fois la
# limite.
private def rejected(code : String, pem : String) : Nil
  expect_acme_error(code) { Acme::Crypto::Key.from_pem(pem) }
end

describe "mémoire" do
  it "reste stable en créant, écrivant et relisant des clés" do
    growth { Acme::Crypto::Key.from_pem(Acme::Crypto::Key.generate.to_pem) }.should be < LIMIT
  end

  it "reste stable en créant des CSR" do
    key = Acme::Crypto::Key.generate
    growth { Acme::Crypto.csr(key, ["example.net"]) }.should be < LIMIT
  end

  it "reste stable en signant" do
    key = Acme::Crypto::Key.generate
    growth { key.sign("test".to_slice) }.should be < LIMIT
  end

  it "reste stable en lisant des certificats" do
    key = Acme::Crypto::Key.generate
    pem = TestCA.new("Racine").issue(key, ["example.net"])
    growth { Acme::Crypto::CertificateChain.from_pem(pem).leaf.for_key?(key) }.should be < LIMIT
  end

  it "reste stable quand les opérations échouent" do
    other_curve = OpenSSLCli.run!(["ecparam", "-name", "secp256k1", "-genkey"])
    growth do
      rejected("invalidKey", "pas une clé")
      rejected("unsupportedKey", other_curve)
      expect_acme_error("cryptoFailure") { Acme::Crypto::P256Key.raw_signature(Bytes[0x30]) }
      expect_acme_error("invalidCertificate") { Acme::Crypto::Certificate.new(Bytes[0x30]) }
    end.should be < LIMIT
  end
end
