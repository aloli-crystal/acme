require "../spec_helper"

private ACCOUNT = {status: "valid", contact: ["mailto:a@example.net"], orders: "https://ca.test/orders"}.to_json

private def start(directory = DIRECTORY_JSON)
  FakeTransport.new.reply(200, directory).reply(200, Replay_Nonce: "n1")
end

private def build(transport, key = Acme::Crypto::Key.generate, **options)
  Acme::Client.new(DIRECTORY_URL, key, transport, **options)
end

describe Acme::Client do
  describe "#create_account" do
    it "crée le compte, puis signe avec son URL" do
      transport = start
        .reply(201, ACCOUNT, Location: "https://ca.test/account/1", Replay_Nonce: "n2")
        .reply(200, ACCOUNT)
      key = Acme::Crypto::Key.generate
      client = build(transport, key)
      account = client.create_account(contacts: ["mailto:a@example.net"], terms_agreed: true)
      account.url.should eq("https://ca.test/account/1")
      account.valid?.should be_true
      account.contacts.should eq(["mailto:a@example.net"])
      client.account_url.should eq(account.url)

      request = transport.requests.last
      request.url.should eq("https://ca.test/account")
      JSON.parse(request.payload).should eq({"contact" => ["mailto:a@example.net"], "termsOfServiceAgreed" => true})
      request.protected_header["jwk"]["x"].should eq(key.public_jwk["x"])
      request.protected_header["kid"]?.should be_nil

      client.account.url.should eq(account.url)
      request = transport.requests.last
      request.payload.should eq("")
      request.protected_header["kid"].should eq(account.url)
      request.protected_header["jwk"]?.should be_nil
    end

    it "n'envoie rien si les conditions d'utilisation ne sont pas acceptées" do
      transport = FakeTransport.new.reply(200, DIRECTORY_JSON)
      error = expect_acme_error("termsNotAgreed") { build(transport).create_account }
      error.params.should eq({"terms" => "https://ca.test/terms"})
      transport.requests.size.should eq(1)
    end

    it "ne dit rien des conditions quand l'autorité n'en a pas" do
      directory = {newNonce: "https://ca.test/nonce", newAccount: "https://ca.test/account"}.to_json
      transport = start(directory).reply(201, %({"status":"valid"}), Location: "https://ca.test/account/1")
      build(transport).create_account.contacts.should be_empty
      transport.requests.last.payload.should eq("{}")
    end

    it "refuse un contact mal formé sans rien envoyer" do
      ["", "a@example.net", "mailto:", "mailto:a@example.net?subject=x", "mailto:a@example.net,b@example.net"].each do |contact|
        error = expect_acme_error("invalidContactUrl") do
          build(FakeTransport.new).create_account(contacts: [contact], terms_agreed: true)
        end
        error.params["contact"].should eq(contact)
      end
    end

    it "exige l'URL du compte" do
      error = expect_acme_error("invalidResponse") { build(start.reply(201, ACCOUNT)).create_account(terms_agreed: true) }
      error.params["field"].should eq("Location")
    end

    it "joint la liaison à un compte externe" do
      transport = start.reply(201, ACCOUNT, Location: "https://ca.test/account/1")
      key = Acme::Crypto::Key.generate
      mac = Acme::JOSE.base64url("cle mac de test 0123456789abcdef")
      external = Acme::Client::ExternalAccount.new("kid-1", mac)
      build(transport, key).create_account(terms_agreed: true, external_account: external)

      binding = JSON.parse(transport.requests.last.payload)["externalAccountBinding"]
      encoded_header = binding["protected"].as_s
      encoded_payload = binding["payload"].as_s
      JSON.parse(Acme::JOSE.base64url_decode(encoded_header).to_s_utf8)
        .should eq({"alg" => "HS256", "kid" => "kid-1", "url" => "https://ca.test/account"})
      Acme::JOSE.base64url_decode(encoded_payload).to_s_utf8.should eq(Acme::JOSE.jwk(key))
      # Calcul indépendant, par la commande openssl.
      output = OpenSSLCli.run!(["dgst", "-sha256", "-hmac", "cle mac de test 0123456789abcdef"], "#{encoded_header}.#{encoded_payload}")
      Acme::JOSE.base64url_decode(binding["signature"].as_s).hexstring.should eq(output.strip.split.last)
    end
  end

  describe "#find_account" do
    it "renvoie le compte de la clé sans en créer" do
      transport = start.reply(200, ACCOUNT, Location: "https://ca.test/account/1")
      client = build(transport)
      client.find_account.try(&.url).should eq("https://ca.test/account/1")
      client.account_url.should eq("https://ca.test/account/1")
      transport.requests.last.payload.should eq(%({"onlyReturnExisting":true}))
    end

    it "renvoie nil s'il n'existe pas" do
      client = build(start.problem(400, "accountDoesNotExist"))
      client.find_account.should be_nil
      client.account_url.should be_nil
    end

    it "laisse passer les autres erreurs" do
      expect_acme_error("unauthorized") { build(start.problem(401, "unauthorized")).find_account }
    end
  end

  it "reprend un compte par son URL" do
    transport = start.reply(200, ACCOUNT)
    build(transport, account_url: "https://ca.test/account/7").account.url.should eq("https://ca.test/account/7")
    transport.requests.last.protected_header["kid"].should eq("https://ca.test/account/7")
  end

  it "demande un compte avant toute commande" do
    expect_acme_error("noAccount") { build(start).create_order(["example.net"]) }
  end
end

describe Acme::Client::ExternalAccount do
  it "tolère le = final de la clé MAC" do
    Acme::Client::ExternalAccount.new("kid", "YWI=").key_id.should eq("kid")
  end

  it "refuse une clé ou un identifiant mal formé, sans les montrer" do
    ["", "=", "a+b/", "clé", "A"].each do |mac|
      error = expect_acme_error("invalidMacKey") { Acme::Client::ExternalAccount.new("kid", mac) }
      error.params.should be_empty
      error.cause.should be_nil
    end
    ["", "é", "a\nb"].each do |kid|
      expect_acme_error("invalidMacKeyId") { Acme::Client::ExternalAccount.new(kid, "YWJj") }
    end
  end

  it "ne montre pas la clé MAC" do
    external = Acme::Client::ExternalAccount.new("kid-1", "YWJj")
    "#{external} #{external.inspect} #{external.pretty_inspect}".should_not match(/YWJj|97|abc/)
  end
end
