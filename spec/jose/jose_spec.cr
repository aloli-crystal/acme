require "../spec_helper"

private alias JOSE = Acme::JOSE

private def decoded(text : JSON::Any) : String
  String.new(JOSE.base64url_decode(text.as_s))
end

private def verify?(key : Acme::Crypto::Key, signing_input : String, signature : String) : Bool
  OpenSSLCli.verify?(EcDer.public_pem(key.public_jwk), JOSE.base64url_decode(signature), signing_input.to_slice)
end

describe Acme::JOSE do
  describe ".base64url" do
    it "encode sans bourrage, avec l'alphabet url" do
      JOSE.base64url("").should eq("")
      # RFC 4648, section 10, sans le bourrage.
      {"f" => "Zg", "fo" => "Zm8", "foo" => "Zm9v", "foob" => "Zm9vYg"}.each do |text, encoded|
        JOSE.base64url(text).should eq(encoded)
      end
      # RFC 7515, annexe C.
      JOSE.base64url(Bytes[3, 236, 255, 224, 193]).should eq("A-z_4ME")
    end
  end

  describe ".base64url_decode" do
    it "relit toutes les longueurs" do
      (0..66).each do |size|
        data = Random::Secure.random_bytes(size)
        JOSE.base64url_decode(JOSE.base64url(data)).should eq(data)
      end
    end

    it "refuse tout ce qui n'est pas du base64url canonique" do
      ["Zg==", "Zm8=", "=", "Z", "Zm9vY", "A+z/4ME", "Zm9v\n", " Zm9v", "Zm 9v", "Zm9v\0", "é", "\xff", "Zh", "Zm9"].each do |text|
        expect_acme_error("invalidBase64url") { JOSE.base64url_decode(text) }
      end
    end
  end

  describe ".thumbprint" do
    it "donne l'empreinte de l'exemple RSA de la RFC 7638, section 3.1" do
      key = RfcVectors::RsaPublicKey.new
      JOSE.jwk(key).should eq(%({"e":"AQAB","kty":"RSA","n":"#{RfcVectors::RSA_N}"}))
      JOSE.thumbprint(key).should eq(RfcVectors::RSA_THUMBPRINT)
    end

    it "donne pour une clé EC la même empreinte qu'openssl" do
      json = %({"crv":"P-256","kty":"EC","x":"#{RfcVectors::A3_X}","y":"#{RfcVectors::A3_Y}"})
      JOSE.jwk(RfcVectors.a3_key).should eq(json)
      hex = OpenSSLCli.run!(["dgst", "-sha256"], json).split.last
      JOSE.thumbprint(RfcVectors.a3_key).should eq(JOSE.base64url(hex.hexbytes))
    end
  end

  describe ".compact" do
    it "suit l'exemple ES256 de la RFC 7515, annexe A.3" do
      key = RfcVectors.a3_key
      # La signature publiée vérifie, et la nôtre porte sur la même entrée. Elles
      # diffèrent : ECDSA tire un nombre aléatoire à chaque signature.
      verify?(key, RfcVectors::A3_SIGNING_INPUT, RfcVectors::A3_SIGNATURE).should be_true
      signing_input, _, signature = JOSE.compact(key, RfcVectors::A3_PAYLOAD).rpartition('.')
      signing_input.should eq(RfcVectors::A3_SIGNING_INPUT)
      verify?(key, signing_input, signature).should be_true
      verify?(key, signing_input + "A", signature).should be_false
    end
  end

  describe ".sign" do
    url = "https://example.com/acme/new-account?a=1&b=é"

    it "place jwk dans l'en-tête protégé en l'absence de kid" do
      key = Acme::Crypto::Key.generate
      jws = JSON.parse(JOSE.sign(key, %({"a":1}), url, "nonce-1"))
      jws.as_h.keys.should eq(%w[protected payload signature])
      header = JSON.parse(decoded(jws["protected"]))
      header.as_h.keys.should eq(%w[alg jwk nonce url])
      header["alg"].should eq("ES256")
      header["jwk"].to_json.should eq(JOSE.jwk(key))
      header["nonce"].should eq("nonce-1")
      header["url"].should eq(url)
      decoded(jws["payload"]).should eq(%({"a":1}))
      verify?(key, "#{jws["protected"]}.#{jws["payload"]}", jws["signature"].as_s).should be_true
    end

    it "place kid, et lui seul, quand il est donné" do
      key = Acme::Crypto::Key.generate
      kid = "https://example.com/acme/acct/1"
      jws = JSON.parse(JOSE.sign(key, "{}", url, "nonce-2", kid))
      header = JSON.parse(decoded(jws["protected"]))
      header.as_h.keys.should eq(%w[alg kid nonce url])
      header["kid"].should eq(kid)
      jws["payload"].should eq("e30")
      verify?(key, "#{jws["protected"]}.#{jws["payload"]}", jws["signature"].as_s).should be_true
    end

    it "garde un contenu vide pour POST-as-GET" do
      key = Acme::Crypto::Key.generate
      jws = JSON.parse(JOSE.sign(key, "", url, "nonce-3", "kid"))
      jws["payload"].should eq("")
      verify?(key, "#{jws["protected"]}.", jws["signature"].as_s).should be_true
    end

    it "n'écrit jamais la partie privée de la clé" do
      body = JOSE.sign(RfcVectors.a3_key, "", url, "nonce-4")
      (body + decoded(JSON.parse(body)["protected"])).should_not contain(RfcVectors::A3_D)
    end

    it "échappe les valeurs venues du serveur" do
      kid = %(a","url":"https://evil.example)
      jws = JSON.parse(JOSE.sign(Acme::Crypto::Key.generate, "", url, "nonce", kid))
      header = JSON.parse(decoded(jws["protected"]))
      header["kid"].should eq(kid)
      header["url"].should eq(url)
    end

    it "refuse un nonce hors de base64url" do
      ["", "a=", "a+b", "a b", "a\n", "é", "\xff"].each do |nonce|
        expect_acme_error("invalidNonce") { JOSE.sign(RfcVectors.a3_key, "", url, nonce) }
      end
    end

    it "refuse une url ou un kid vide, ou qui n'est pas en UTF-8" do
      ["", "https://example.com/\xff"].each do |value|
        error = expect_acme_error("invalidUrl") { JOSE.sign(RfcVectors.a3_key, "", value, "n") }
        error.params["url"].valid_encoding?.should be_true
        error = expect_acme_error("invalidKid") { JOSE.sign(RfcVectors.a3_key, "", url, "n", value) }
        error.params["kid"].valid_encoding?.should be_true
      end
    end
  end
end
