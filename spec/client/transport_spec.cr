require "../spec_helper"

# Rend accessible la requête signée, que les ressources utilisent.
private class SigningClient < Acme::Client
  def send(url : String, payload : String = "", kid : String? = "https://ca.test/account/1") : Response
    post(url, payload, kid: kid)
  end
end

private def build(transport, **options)
  SigningClient.new(DIRECTORY_URL, Acme::Crypto::Key.generate, transport, **options)
end

private def ready_transport
  FakeTransport.new.reply(200, DIRECTORY_JSON).reply(200, Replay_Nonce: "n1")
end

describe Acme::Client do
  describe "#directory" do
    it "lit le répertoire une seule fois" do
      transport = FakeTransport.new.reply(200, DIRECTORY_JSON)
      client = build(transport, user_agent: "bezel/1.0", language: "fr, en;q=0.5")
      directory = client.directory
      client.directory.should eq(directory)
      directory.url?("newOrder").should eq("https://ca.test/order")
      directory.url?("newAuthz").should be_nil
      directory.url?("meta").should be_nil
      directory.meta.terms_of_service.should eq("https://ca.test/terms")
      directory.meta.caa_identities.should eq(["ca.test"])
      directory.meta.external_account_required?.should be_false

      request = transport.requests.first
      {request.method, request.url, request.body}.should eq({"GET", DIRECTORY_URL, ""})
      request.headers["User-Agent"].should eq("bezel/1.0 acme/#{Acme::VERSION} Crystal/#{Crystal::VERSION}")
      request.headers["Accept-Language"].should eq("fr, en;q=0.5")
      request.headers.has_key?("Content-Type").should be_false
    end

    it "accepte un répertoire sans métadonnées" do
      client = build(FakeTransport.new.reply(200, %({"newNonce":"https://ca.test/nonce"})))
      client.directory.meta.terms_of_service.should be_nil
    end

    it "refuse un corps inattendu" do
      ["", "<html>", "[]", "null", %({"meta":[]}), %({"meta":{"caaIdentities":"x"}})].each do |body|
        error = expect_acme_error("invalidResponse") { build(FakeTransport.new.reply(200, body)).directory }
        error.params.should eq({"url" => DIRECTORY_URL, "field" => "body"})
      end
    end

    it "refuse une redirection" do
      error = expect_acme_error("unexpectedStatus") { build(FakeTransport.new.reply(302, Location: "/x")).directory }
      error.params["status"].should eq("302")
    end

    it "signale une ressource absente" do
      error = expect_acme_error("unsupportedResource") { build(FakeTransport.new.reply(200, "{}")).send("https://ca.test/x") }
      error.params["resource"].should eq("newNonce")
    end
  end

  describe "requêtes signées" do
    it "demande un nonce, puis réutilise celui de chaque réponse" do
      transport = ready_transport.reply(200, Replay_Nonce: "n2").reply(200)
      client = build(transport)
      client.send("https://ca.test/a", "{}")
      client.send("https://ca.test/b")

      transport.requests.map { |request| {request.method, request.url} }.should eq([
        {"GET", DIRECTORY_URL}, {"HEAD", "https://ca.test/nonce"},
        {"POST", "https://ca.test/a"}, {"POST", "https://ca.test/b"},
      ])
      first, second = transport.requests[2..]
      first.headers["Content-Type"].should eq("application/jose+json")
      first.protected_header["nonce"].should eq("n1")
      first.protected_header["url"].should eq("https://ca.test/a")
      first.payload.should eq("{}")
      second.protected_header["nonce"].should eq("n2")
      second.payload.should eq("")
    end

    it "ignore un Replay-Nonce mal formé" do
      ["", "n+1", "n=", "n 1", "é"].each do |nonce|
        transport = FakeTransport.new.reply(200, DIRECTORY_JSON).reply(200, Replay_Nonce: nonce)
        error = expect_acme_error("noNonce") { build(transport).send("https://ca.test/a") }
        error.params["url"].should eq("https://ca.test/nonce")
      end
    end

    it "recommence après badNonce avec le nonce de la réponse" do
      transport = ready_transport
        .problem(400, "badNonce", Replay_Nonce: "n2")
        .problem(400, "badNonce", Replay_Nonce: "n3")
        .reply(200, "ok")
      build(transport).send("https://ca.test/a", "{}").body.should eq("ok")
      posts = transport.requests[2..]
      posts.map(&.protected_header.["nonce"].as_s).should eq(["n1", "n2", "n3"])
      posts.map(&.payload).should eq(["{}"] * 3)
    end

    it "demande un nouveau nonce si la réponse badNonce n'en porte pas" do
      transport = ready_transport.problem(400, "badNonce").reply(200, Replay_Nonce: "n2").reply(200)
      build(transport).send("https://ca.test/a")
      transport.requests.last.protected_header["nonce"].should eq("n2")
    end

    it "abandonne après trop de badNonce" do
      transport = ready_transport
      3.times { |i| transport.problem(400, "badNonce", Replay_Nonce: "x#{i}") }
      error = expect_acme_error("badNonce") { build(transport, max_nonce_retries: 2).send("https://ca.test/a") }
      error.should be_a(Acme::BadNonce)
      transport.finished?.should be_true
    end

    it "garde le nonce d'une réponse d'erreur, sans recommencer la requête" do
      transport = ready_transport.problem(403, "unauthorized", "non", Replay_Nonce: "n2").reply(200)
      client = build(transport)
      expect_acme_error("unauthorized") { client.send("https://ca.test/a") }
      client.send("https://ca.test/b")
      transport.requests.last.protected_header["nonce"].should eq("n2")
    end
  end

  describe "erreurs de l'autorité" do
    it "donne le code, le détail et les sous-problèmes" do
      body = {
        type:        "urn:ietf:params:acme:error:malformed",
        detail:      "Noms refusés\e[31m",
        subproblems: [{
          type:       "urn:ietf:params:acme:error:rejectedIdentifier",
          detail:     "Refusé",
          identifier: {type: "dns", value: "example.net"},
        }],
      }.to_json
      error = expect_acme_error("malformed") { build(ready_transport.reply(403, body)).send("https://ca.test/a") }
      error = error.as(Acme::ProblemError)
      error.status.should eq(403)
      error.type.should eq("urn:ietf:params:acme:error:malformed")
      error.detail.should eq("Noms refusés\e[31m")
      error.params.should eq({
        "status" => "403", "url" => "https://ca.test/a",
        "type" => "urn:ietf:params:acme:error:malformed", "detail" => "Noms refusés\\e[31m",
      })
      error.subproblems.map { |problem| {problem.code, problem.detail, problem.identifier.try(&.value)} }
        .should eq([{"rejectedIdentifier", "Refusé", "example.net"}])
    end

    it "utilise unknownProblem hors de l'espace de noms d'ACME, ou sans document" do
      {
        %({"type":"https://ca.test/errors/x","detail":"d"}) => "https://ca.test/errors/x",
        %({"type":"urn:ietf:params:acme:error:a b"})        => "urn:ietf:params:acme:error:a b",
        %({"type":"urn:ietf:params:acme:error:"})           => "urn:ietf:params:acme:error:",
        %({"detail":"d"})                                   => "about:blank",
        "<html>502</html>"                                  => "about:blank",
        ""                                                  => "about:blank",
      }.each do |body, type|
        error = expect_acme_error("unknownProblem") { build(ready_transport.reply(502, body)).send("https://ca.test/a") }
        error.as(Acme::ProblemError).type.should eq(type)
      end
    end

    it "donne le délai d'une limite de débit" do
      transport = ready_transport.problem(429, "rateLimited", "trop", Retry_After: "120")
      error = expect_acme_error("rateLimited") { build(transport).send("https://ca.test/a") }
      error.as(Acme::RateLimited).retry_after.should eq(2.minutes)
      error.params["retryAfter"].should eq("120")
    end

    it "ne montre ni la clé, ni le corps signé" do
      key = Acme::Crypto::Key.generate
      client = SigningClient.new(DIRECTORY_URL, key, ready_transport.problem(400, "malformed"))
      error = expect_acme_error("malformed") { client.send("https://ca.test/a", %({"secret":"valeur"})) }
      text = "#{error.inspect_with_backtrace} #{error.params} #{client.inspect}"
      text.should_not contain("signature")
      text.should_not contain(key.public_jwk["x"])
      client.inspect.should eq("#<SigningClient https://ca.test/dir>")
    end
  end

  describe ".retry_after" do
    it "lit des secondes ou une date" do
      now = Time.utc(2026, 12, 17, 10, 0, 0)
      {
        "0"                             => 0.seconds,
        " 7 "                           => 7.seconds,
        "Thu, 17 Dec 2026 10:01:30 GMT" => 90.seconds,
        "Thu, 17 Dec 2026 09:00:00 GMT" => 0.seconds,
        "-1"                            => nil,
        "1.5"                           => nil,
        "99999999999999999999"          => nil,
        "demain"                        => nil,
        ""                              => nil,
      }.each do |value, expected|
        Acme::Client.retry_after(HTTP::Headers{"Retry-After" => value}, now).should eq(expected)
      end
      Acme::Client.retry_after(HTTP::Headers.new).should be_nil
    end
  end
end
