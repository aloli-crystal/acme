require "../spec_helper"

private alias Key = Acme::Crypto::Key

private def genpkey(*options : String) : String
  OpenSSLCli.run!(["genpkey"] + options.to_a)
end

private P256 = {"-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-pkeyopt", "ec_param_enc:named_curve"}

# Clé SM2, créée pour ce test par openssl. Son SubjectPublicKeyInfo fait 91 octets,
# comme celui d'une clé P-256 : seul l'identifiant de courbe les distingue.
private SM2_PEM = <<-PEM
  -----BEGIN PRIVATE KEY-----
  MIGHAgEAMBMGByqGSM49AgEGCCqBHM9VAYItBG0wawIBAQQgSkXd97tvFYBgDjFn
  VK3VfoBHPaZyENPLXMWPHnygg4ChRANCAAQA1oCwJ3XpHQnEAVJKMcme/7RLAFcD
  UU0ZJcQe3AjkqYCFSlH/3ERsYZaBlhg3Guxa4Q9Bfz7dxksqtJxrbHI4
  -----END PRIVATE KEY-----
  PEM

# `fail!` et `with_clean_error_queue` ne sont accessibles que dans leur module.
module Acme::Crypto
  def self.failure_for_spec
    with_clean_error_queue do
      LibCrypto.obj_txt2obj("pas.un.oid", 1)
      fail!("OBJ_txt2obj")
    end
  end
end

describe Acme::Crypto::Key do
  describe ".generate" do
    it "crée une clé P-256 qu'openssl reconnaît" do
      text = OpenSSLCli.run!(["pkey", "-noout", "-text"], Key.generate.to_pem)
      text.should contain("prime256v1")
      text.should contain("256 bit")
    end

    it "crée une clé différente à chaque appel" do
      Key.generate.public_jwk.should_not eq(Key.generate.public_jwk)
    end
  end

  describe ".from_pem et #to_pem" do
    it "font un aller-retour sans perte" do
      key = Key.generate
      pem = key.to_pem
      pem.should start_with("-----BEGIN PRIVATE KEY-----\n")
      pem.should end_with("-----END PRIVATE KEY-----\n")
      copy = Key.from_pem(pem)
      copy.to_pem.should eq(pem)
      copy.public_jwk.should eq(key.public_jwk)
    end

    it "chargent une clé PKCS#8 créée par openssl" do
      pem = genpkey(*P256)
      key = Key.from_pem(pem)
      EcDer.public_pem(key.public_jwk).gsub(/\s/, "")
        .should eq(OpenSSLCli.run!(["pkey", "-pubout"], pem).gsub(/\s/, ""))
    end

    it "chargent une clé SEC 1 précédée de ses paramètres" do
      pem = OpenSSLCli.run!(["ecparam", "-name", "prime256v1", "-genkey"])
      pem.should contain("BEGIN EC PARAMETERS")
      pem.should contain("BEGIN EC PRIVATE KEY")
      key = Key.from_pem(pem)
      signature = key.sign("test".to_slice)
      OpenSSLCli.verify?(OpenSSLCli.run!(["pkey", "-pubout"], pem), signature, "test".to_slice).should be_true
    end

    it "conservent les zéros de tête de x et de y" do
      keys = Array.new(1500) { Key.generate.public_jwk }
      {"x", "y"}.each do |name|
        keys.each(&.[name].bytesize.should(eq(43)))
        short = keys.find { |jwk| Base64.decode(jwk[name])[0] == 0 }
        # Probabilité de ne pas en trouver : (255/256)^1500, soit 0,3 %.
        OpenSSLCli.run(["pkey", "-pubin", "-noout"], EcDer.public_pem(short)).success.should be_true if short
      end
    end
  end

  describe ".from_pem" do
    it "refuse un PEM invalide" do
      truncated = Key.generate.to_pem.lines[0, 2].join('\n')
      garbage = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
      ["", "\0", "pas une clé", truncated, garbage].each do |pem|
        expect_acme_error("invalidKey") { Key.from_pem(pem) }
      end
    end

    it "refuse une clé publique seule" do
      expect_acme_error("invalidKey") { Key.from_pem(EcDer.public_pem(Key.generate.public_jwk)) }
    end

    it "refuse une clé dont les parties publique et privée ne correspondent pas" do
      point = Key.generate.public_jwk
      secret = Bytes.new(32, 1_u8)
      pem = EcDer.private_pem(secret, Base64.decode(point["x"]), Base64.decode(point["y"]))
      expect_acme_error("invalidKey") { Key.from_pem(pem) }
    end

    it "refuse une clé publique hors de la courbe" do
      pem = EcDer.private_pem(Bytes.new(32, 1_u8), Bytes.new(32, 2_u8), Bytes.new(32, 3_u8))
      expect_acme_error("invalidKey") { Key.from_pem(pem) }
    end

    it "refuse une autre courbe et un autre type de clé" do
      [
        genpkey("-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384", "-pkeyopt", "ec_param_enc:named_curve"),
        # Même corps de 256 bits que P-256, mais un SubjectPublicKeyInfo de 88
        # octets au lieu de 91.
        OpenSSLCli.run!(["ecparam", "-name", "secp256k1", "-genkey"]),
        genpkey("-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"),
        SM2_PEM,
      ].each do |pem|
        expect_acme_error("unsupportedKey") { Key.from_pem(pem) }
      end
    end

    it "refuse une clé chiffrée sans demander de phrase secrète" do
      pem = Key.generate.to_pem
      pkcs8 = OpenSSLCli.run!(["pkcs8", "-topk8", "-v2", "aes-256-cbc", "-passout", "pass:phrase-de-test"], pem)
      pkcs8.should contain("BEGIN ENCRYPTED PRIVATE KEY")
      sec1 = OpenSSLCli.run!(["ec", "-aes-256-cbc", "-passout", "pass:phrase-de-test"], pem)
      sec1.should contain("ENCRYPTED")
      [pkcs8, sec1].each do |encrypted|
        expect_acme_error("encryptedKey") { Key.from_pem(encrypted) }
      end
    end

    it "laisse la file d'erreurs d'OpenSSL vide après un échec" do
      expect_acme_error("invalidKey") { Key.from_pem("pas une clé") }
      LibCrypto.err_get_error.should eq(0)
    end

    it "ne met rien de la clé dans l'erreur" do
      pem = OpenSSLCli.run!(["ecparam", "-name", "secp256k1", "-genkey"])
      error = expect_acme_error("unsupportedKey") { Key.from_pem(pem) }
      error.params.should be_empty
      error.cause.should be_nil
    end
  end

  describe "#sign" do
    it "produit 64 octets qu'openssl vérifie" do
      key = Key.generate
      public_pem = EcDer.public_pem(key.public_jwk)
      ["", "a", "x" * 100_000].each do |text|
        signature = key.sign(text.to_slice)
        signature.size.should eq(64)
        OpenSSLCli.verify?(public_pem, signature, text.to_slice).should be_true
      end
      OpenSSLCli.verify?(public_pem, key.sign("a".to_slice), "b".to_slice).should be_false
    end

    it "conserve les zéros de tête de r et de s" do
      key = Key.generate
      public_pem = EcDer.public_pem(key.public_jwk)
      data = "zéros de tête".to_slice
      # Un premier octet nul arrive une fois sur 256. Échouer après 20 000
      # tirages a une probabilité de l'ordre de 10^-34.
      {0, 32}.each do |offset|
        signature = nil
        20_000.times do
          candidate = key.sign(data)
          break signature = candidate if candidate[offset] == 0
        end
        signature = signature.should_not be_nil
        signature.size.should eq(64)
        OpenSSLCli.verify?(public_pem, signature, data).should be_true
      end
    end

    it "ne dépend pas d'une erreur OpenSSL laissée par un autre code" do
      LibCrypto.obj_txt2obj("pas.un.oid", 1)
      Key.generate.sign("test".to_slice).size.should eq(64)
      LibCrypto.err_get_error.should eq(0)
    end
  end

  describe "#public_jwk" do
    it "donne les membres obligatoires dans l'ordre lexicographique" do
      jwk = Key.generate.public_jwk
      jwk.keys.should eq(%w[crv kty x y])
      jwk["crv"].should eq("P-256")
      jwk["kty"].should eq("EC")
    end
  end

  it "ne révèle rien par to_s, inspect ou pretty_inspect" do
    key = Key.generate
    expected = "#<Acme::Crypto::P256Key ES256>"
    key.to_s.should eq(expected)
    key.inspect.should eq(expected)
    key.pretty_inspect.should eq(expected)
    [key].inspect.should eq("[#{expected}]")
    key.jws_algorithm.should eq("ES256")
  end

  it "se copie sans libérer deux fois la clé" do
    key = Key.generate
    key.dup.should be(key)
    key.clone.should be(key)
  end
end

describe "Acme::Crypto::P256Key.raw_signature" do
  it "complète r et s à 32 octets" do
    [
      {Bytes[1], Bytes[2]},
      {Bytes[0x80], Bytes.new(32, 0xff_u8)},
      {Bytes.new(31, 0x7f_u8), Bytes.new(30, 0xff_u8)},
    ].each do |first, second|
      expected = Bytes.new(64)
      first.copy_to(expected[32 - first.size, first.size])
      second.copy_to(expected[64 - second.size, second.size])
      der = EcDer.tlv(0x30, EcDer.integer(first), EcDer.integer(second))
      Acme::Crypto::P256Key.raw_signature(der).should eq(expected)
    end
  end

  it "n'attribue pas à l'opération une erreur laissée par un autre code" do
    failure = -> { expect_acme_error("cryptoFailure") { Acme::Crypto::P256Key.raw_signature(Bytes[0x30]) }.params }
    expected = failure.call
    expected["operation"].should eq("d2i_ECDSA_SIG")
    LibCrypto.obj_txt2obj("pas.un.oid", 1)
    failure.call.should eq(expected)
  end

  it "refuse un DER invalide ou un entier trop long" do
    too_long = EcDer.tlv(0x30, EcDer.integer(Bytes.new(33, 1_u8)), EcDer.integer(Bytes[1]))
    [Bytes[0x30, 0x02, 0x02], too_long].each do |der|
      error = expect_acme_error("cryptoFailure") { Acme::Crypto::P256Key.raw_signature(der) }
      error.params.has_key?("operation").should be_true
    end
    LibCrypto.err_get_error.should eq(0)
  end
end

describe "Acme::Crypto.fail!" do
  it "donne l'opération et l'erreur d'OpenSSL" do
    error = expect_acme_error("cryptoFailure") { Acme::Crypto.failure_for_spec }
    error.params.keys.should eq(%w[operation openssl])
    error.params["operation"].should eq("OBJ_txt2obj")
    error.params["openssl"].should match(/\Aerror:[0-9A-F]+:/i)
    LibCrypto.err_get_error.should eq(0)
  end
end
