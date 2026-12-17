require "../spec_helper"

# Token d'exemple de la RFC 8555, section 8.4.
private TOKEN = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA"

describe Acme::Challenge do
  it "assemble le token et l'empreinte de la clé" do
    Acme::Challenge.key_authorization(TOKEN, RfcVectors::RsaPublicKey.new)
      .should eq("#{TOKEN}.#{RfcVectors::RSA_THUMBPRINT}")
  end

  it "refuse un token vide ou hors de l'alphabet base64url" do
    key = RfcVectors::RsaPublicKey.new
    ["", "../etc/passwd", "a/b", "a.b", "a=", "a+b", "a b", "a\n", "a\0", "é", "\xff", "~a"].each do |token|
      expect_acme_error("invalidToken") { Acme::Challenge.key_authorization(token, key) }
    end
  end

  it "calcule la même valeur DNS-01 qu'openssl" do
    authorization = Acme::Challenge.key_authorization(TOKEN, Acme::Crypto::Key.generate)
    value = Acme::Challenge.dns01_value(authorization)
    value.bytesize.should eq(43)
    hex = OpenSSLCli.run!(["dgst", "-sha256"], authorization).split.last
    value.should eq(Acme::JOSE.base64url(hex.hexbytes))
  end
end
