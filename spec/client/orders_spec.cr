require "../spec_helper"

# Horloge simulée : `pause` avance le temps sans attendre.
private class TimelessClient < Acme::Client
  getter pauses = [] of Time::Span
  @clock : Time::Instant = Time.instant

  protected def now : Time::Instant
    @clock
  end

  protected def pause(delay : Time::Span) : Nil
    @pauses << delay
    @clock += delay
  end
end

private ORDER_URL = "https://ca.test/order/1"

private def order_json(status, certificate = nil, error = nil, names = ["example.net"])
  {
    status: status, finalize: "#{ORDER_URL}/finalize", certificate: certificate, error: error,
    identifiers: names.map { |name| {type: "dns", value: name} }, authorizations: ["https://ca.test/authz/1"],
  }.to_json
end

private def authorization_json(status, error = nil, wildcard = nil)
  {
    status: status, wildcard: wildcard, identifier: {type: "dns", value: "example.net"},
    challenges: [
      {type: "http-01", url: "https://ca.test/chall/1", status: "pending", token: "jeton-1"},
      {type: "dns-01", url: "https://ca.test/chall/2", status: status, token: "jeton-2", error: error},
    ],
  }.to_json
end

private def start
  FakeTransport.new.reply(200, DIRECTORY_JSON).reply(200, Replay_Nonce: "n0")
end

private def build(transport, key = Acme::Crypto::Key.generate)
  TimelessClient.new(DIRECTORY_URL, key, transport, account_url: "https://ca.test/account/1")
end

private def read(type, json)
  type.from_json(json)
end

private def order(status = "valid", certificate : String? = "https://ca.test/cert/1")
  build(start.reply(200, order_json(status, certificate))).order(ORDER_URL)
end

private def authorization(status = "pending")
  build(start.reply(200, authorization_json(status))).authorization("https://ca.test/authz/1")
end

describe Acme::Client do
  describe "#create_order" do
    it "commande les noms, en minuscules et sans doublon" do
      transport = start.reply(201, order_json("pending", names: ["*.example.net", "example.net"]), Location: ORDER_URL)
      order = build(transport).create_order(["Example.net", "*.example.net", "example.net"])
      order.url.should eq(ORDER_URL)
      order.pending?.should be_true
      order.names.should eq(["*.example.net", "example.net"])
      order.authorization_urls.should eq(["https://ca.test/authz/1"])
      JSON.parse(transport.requests.last.payload).should eq({"identifiers" => [
        {"type" => "dns", "value" => "example.net"}, {"type" => "dns", "value" => "*.example.net"},
      ]})
    end

    it "refuse des noms impossibles sans rien envoyer" do
      expect_acme_error("noName") { build(FakeTransport.new).create_order([] of String) }
      error = expect_acme_error("invalidName") { build(FakeTransport.new).create_order(["a_b.net"]) }
      error.params["name"].should eq("a_b.net")
    end

    it "refuse une commande dont les noms diffèrent" do
      transport = start.reply(201, order_json("pending", names: ["autre.net"]), Location: ORDER_URL)
      error = expect_acme_error("invalidResponse") { build(transport).create_order(["example.net"]) }
      error.params["field"].should eq("identifiers")
    end

    it "refuse une commande incomplète" do
      transport = start.reply(201, %({"status":"pending"}), Location: ORDER_URL)
      expect_acme_error("invalidResponse") { build(transport).create_order(["example.net"]) }
    end
  end

  describe "#authorizations" do
    it "lit chaque autorisation de la commande" do
      key = Acme::Crypto::Key.generate
      transport = start.reply(200, order_json("pending"), Replay_Nonce: "n1").reply(200, authorization_json("pending", wildcard: true))
      client = build(transport, key)
      authorization = client.authorizations(client.order(ORDER_URL)).first
      authorization.url.should eq("https://ca.test/authz/1")
      authorization.domain.should eq("example.net")
      {authorization.wildcard?, authorization.pending?, authorization.valid?}.should eq({true, true, false})
      challenge = authorization.challenge("dns-01")
      client.key_authorization(challenge).should eq("jeton-2.#{Acme::JOSE.thumbprint(key)}")
      transport.requests.last.payload.should eq("")

      authorization.challenge?("tls-alpn-01").should be_nil
      error = expect_acme_error("challengeNotOffered") { authorization.challenge("tls-alpn-01") }
      error.params.should eq({"domain" => "example.net", "challenge" => "tls-alpn-01", "offered" => "http-01, dns-01"})
    end

    it "refuse un défi sans token, ou au token dangereux" do
      [%(null), %("../x"), %("")].each do |token|
        challenge = read(Acme::Client::Challenge, %({"type":"http-01","url":"https://ca.test/c","token":#{token}}))
        expect_acme_error("invalidToken") { build(FakeTransport.new).key_authorization(challenge) }
      end
    end
  end

  describe "#respond" do
    it "envoie un objet vide au défi" do
      transport = start.reply(200, %({"type":"http-01","url":"https://ca.test/chall/1","status":"processing"}))
      build(transport).respond(authorization.challenge("http-01")).status.should eq("processing")
      transport.requests.last.url.should eq("https://ca.test/chall/1")
      transport.requests.last.payload.should eq("{}")
    end
  end

  describe "#wait_authorization" do
    it "attend en doublant le délai, ou en suivant Retry-After" do
      transport = start
      6.times { transport.reply(200, authorization_json("pending"), Replay_Nonce: "n") }
      transport.reply(200, authorization_json("pending"), Replay_Nonce: "n", Retry_After: "20")
      transport.reply(200, authorization_json("pending"), Replay_Nonce: "n", Retry_After: "0")
      transport.reply(200, authorization_json("valid"))
      client = build(transport)
      client.wait_authorization(authorization).valid?.should be_true
      client.pauses.map(&.total_seconds).should eq([1, 2, 4, 8, 10, 10, 20, 1])
    end

    it "s'arrête au bout du délai, après un dernier essai" do
      transport = start
      4.times { transport.reply(200, authorization_json("pending"), Replay_Nonce: "n") }
      client = build(transport)
      error = expect_acme_error("waitTimeout") { client.wait_authorization(authorization, 5.seconds) }
      error.params.should eq({"resource" => "authorization", "url" => "https://ca.test/authz/1", "timeout" => "5"})
      client.pauses.map(&.total_seconds).should eq([1, 2, 2])
      transport.finished?.should be_true
    end

    it "n'attend pas si Retry-After dépasse le délai" do
      client = build(start.reply(200, authorization_json("pending"), Retry_After: "3600"))
      expect_acme_error("waitTimeout") { client.wait_authorization(authorization, 1.minute) }
      client.pauses.should be_empty
    end

    it "donne l'explication de l'autorité quand le défi échoue" do
      problem = {type: "urn:ietf:params:acme:error:dns", detail: "pas de TXT"}
      client = build(start.reply(200, authorization_json("invalid", problem)))
      error = expect_acme_error("authorizationFailed") { client.wait_authorization(authorization) }
      error.params.should eq({
        "domain" => "example.net", "status" => "invalid", "url" => "https://ca.test/authz/1", "challenge" => "dns-01",
        "problem" => "dns", "type" => "urn:ietf:params:acme:error:dns", "detail" => "pas de TXT",
      })
      error.as(Acme::AuthorizationFailed).problem.try(&.detail).should eq("pas de TXT")
    end

    it "échoue aussi pour une autorisation expirée, sans explication" do
      error = expect_acme_error("authorizationFailed") do
        build(start.reply(200, authorization_json("expired"))).wait_authorization(authorization)
      end
      error.params.keys.should eq(%w[domain status url])
    end
  end

  it "désactive une autorisation" do
    transport = start.reply(200, authorization_json("deactivated"))
    build(transport).deactivate_authorization(authorization).status.should eq("deactivated")
    transport.requests.last.payload.should eq(%({"status":"deactivated"}))
  end

  describe "#finalize_order" do
    it "attend que la commande soit prête, envoie la CSR, puis attend l'émission" do
      transport = start
        .reply(200, order_json("pending"), Replay_Nonce: "n1")
        .reply(200, order_json("ready"), Replay_Nonce: "n2")
        .reply(200, order_json("processing"), Replay_Nonce: "n3", Retry_After: "3")
        .reply(200, order_json("valid", "https://ca.test/cert/1"))
      client = build(transport)
      key = Acme::Crypto::Key.generate
      client.finalize_order(order("pending"), key).certificate_url.should eq("https://ca.test/cert/1")
      client.pauses.map(&.total_seconds).should eq([1, 3])
      finalize = transport.requests[-2]
      finalize.url.should eq("#{ORDER_URL}/finalize")
      csr = EcDer.pem("CERTIFICATE REQUEST", Acme::JOSE.base64url_decode(JSON.parse(finalize.payload)["csr"].as_s))
      OpenSSLCli.run!(["req", "-noout", "-text"], csr).should contain("DNS:example.net")
    end

    it "reprend une commande déjà finalisée sans renvoyer la CSR" do
      transport = start.reply(200, order_json("processing"), Replay_Nonce: "n1").reply(200, order_json("valid", "c"))
      build(transport).finalize_order(order("ready"), Acme::Crypto::Key.generate).valid?.should be_true
      transport.requests.all? { |request| !request.url.ends_with?("finalize") }.should be_true

      build(start.reply(200, order_json("valid", "c"))).finalize_order(order, Acme::Crypto::Key.generate).valid?.should be_true
    end

    it "donne l'explication de l'autorité quand la commande échoue" do
      problem = {type: "urn:ietf:params:acme:error:caa", detail: "CAA"}
      error = expect_acme_error("orderFailed") do
        build(start.reply(200, order_json("invalid", error: problem))).finalize_order(order, Acme::Crypto::Key.generate)
      end
      error.params.should eq({
        "names" => "example.net", "url" => ORDER_URL,
        "problem" => "caa", "type" => "urn:ietf:params:acme:error:caa", "detail" => "CAA",
      })
    end

    it "refuse la clé du compte" do
      key = Acme::Crypto::Key.generate
      expect_acme_error("accountKeyReuse") do
        build(FakeTransport.new, key).finalize_order(order, Acme::Crypto::Key.from_pem(key.to_pem))
      end
    end
  end

  describe "#certificate_chain" do
    key = Acme::Crypto::Key.generate
    first = TestCA.new("Racine A")
    second = TestCA.new("Racine B")
    pem_a = first.issue(key, ["example.net"])
    pem_b = second.issue(key, ["example.net"])
    link = %(<https://ca.test/dir>;rel="index", </cert/1/b>; title="a,b;rel=x" ; rel="foo alternate")

    it "télécharge la chaîne par défaut" do
      transport = start.reply(200, pem_a, Link: link)
      build(transport).certificate_chain(order, key).to_pem.should eq(pem_a)
      transport.requests.last.headers["Accept"].should eq("application/pem-certificate-chain")
      transport.requests.last.payload.should eq("")
    end

    it "cherche la racine souhaitée parmi les alternatives" do
      transport = start.reply(200, pem_a, Link: link, Replay_Nonce: "n").reply(200, pem_b)
      build(transport).certificate_chain(order, key, preferred_issuer: "Racine B").to_pem.should eq(pem_b)
      transport.requests.last.url.should eq("https://ca.test/cert/1/b")

      build(start.reply(200, pem_a, Link: link)).certificate_chain(order, key, "Racine A").to_pem.should eq(pem_a)
    end

    it "garde la chaîne par défaut si aucune alternative ne convient" do
      [pem_b, "illisible"].each do |alternate|
        transport = start.reply(200, pem_a, Link: link, Replay_Nonce: "n").reply(200, alternate)
        build(transport).certificate_chain(order, key, "Racine C").to_pem.should eq(pem_a)
        transport.finished?.should be_true
      end
    end

    it "donne toutes les chaînes" do
      transport = start.reply(200, pem_a, Link: link, Replay_Nonce: "n").reply(200, pem_b)
      build(transport).certificate_chains(order, key).map(&.to_pem).should eq([pem_a, pem_b])
    end

    it "refuse un certificat pour une autre clé, ou autre chose qu'un certificat" do
      error = expect_acme_error("certificateKeyMismatch") do
        build(start.reply(200, pem_a)).certificate_chain(order, Acme::Crypto::Key.generate)
      end
      error.params["url"].should eq("https://ca.test/cert/1")
      expect_acme_error("invalidCertificateChain") { build(start.reply(200, pem_a + key.to_pem)).certificate_chain(order, key) }
    end

    it "demande une commande finalisée" do
      error = expect_acme_error("certificateNotReady") { build(FakeTransport.new).certificate_chain(order("ready", nil), key) }
      error.params["url"].should eq(ORDER_URL)
    end
  end
end
