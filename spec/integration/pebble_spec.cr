require "../spec_helper"

# Scénarios de bout en bout, hors de la suite normale : ils demandent le banc de
# `scripts/pebble.sh`, qui définit ces variables.
if ENV["ACME_PEBBLE_DIRECTORY"]?
  describe "Pebble" do
    it "émet un certificat par HTTP-01" do
      PebbleBench.issue(PebbleBench.registered, [PebbleBench.domain], "http-01")
    end

    it "émet un certificat par DNS-01" do
      PebbleBench.issue(PebbleBench.registered, [PebbleBench.domain], "dns-01")
    end

    it "émet un certificat pour un wildcard et son apex" do
      client = PebbleBench.registered
      domain = PebbleBench.domain
      names = [domain, "*.#{domain}"]
      authorizations = client.authorizations(client.create_order(names))
      authorizations.map(&.domain).should eq([domain, domain])
      authorizations.map(&.wildcard?).sort_by!(&.to_s).should eq([false, true])
      authorizations.map(&.challenge("dns-01").token).uniq!.size.should eq(2)
      wildcard = authorizations.find!(&.wildcard?)
      expect_acme_error("challengeNotOffered") { wildcard.challenge("http-01") }

      PebbleBench.issue(client, names, "dns-01")
    end

    it "reprend le compte par sa clé ou par son URL" do
      key = Acme::Crypto::Key.generate
      PebbleBench.client(key).find_account.should be_nil
      url = PebbleBench.registered(key: key).account_url
      PebbleBench.client(key).find_account.try(&.url).should eq(url)

      client = PebbleBench.client(key, account_url: url)
      client.account.valid?.should be_true
      PebbleBench.issue(client, [PebbleBench.domain], "http-01")
    end

    it "lie le compte à un compte externe" do
      client = PebbleBench.client
      client.create_account(terms_agreed: true, external_account: PebbleBench.external_account).valid?.should be_true

      wrong = Acme::Client::ExternalAccount.new(ENV["ACME_PEBBLE_EAB_KID"], "bWF1dmFpc2UgY2xl")
      expect_raises(Acme::ProblemError) do
        PebbleBench.client.create_account(terms_agreed: true, external_account: wrong)
      end

      if client.directory.meta.external_account_required?
        expect_acme_error("externalAccountRequired") { PebbleBench.client.create_account(terms_agreed: true) }
      end
    end

    it "donne la raison d'un défi en échec" do
      client = PebbleBench.registered
      {"http-01" => "unauthorized", "dns-01" => "unauthorized"}.each do |type, problem|
        domain = PebbleBench.domain
        order = client.create_order([domain])
        authorization = client.authorizations(order).first
        # Aucune preuve n'est publiée.
        client.respond(authorization.challenge(type))
        error = expect_acme_error("authorizationFailed") { client.wait_authorization(authorization, 30.seconds) }
        error.params.values_at("domain", "status", "challenge", "problem").should eq({domain, "invalid", type, problem})
        error.params["detail"].should_not be_empty
        expect_acme_error("orderFailed") { client.finalize_order(order, Acme::Crypto::Key.generate, 10.seconds) }
      end
    end

    it "passe outre les nonces refusés" do
      transport = PebbleBench::CountingTransport.new
      client = PebbleBench.registered(transport: transport)
      30.times { client.account }
      transport.bad_nonces.should be > 0 if ENV["PEBBLE_WFE_NONCEREJECT"].to_i >= 30
    end

    it "ne relève pas de défi pour une autorisation déjà valide" do
      client = PebbleBench.registered
      domain = PebbleBench.domain
      PebbleBench.issue(client, [domain], "http-01")
      order = client.create_order([domain])
      authorization = client.authorizations(order).first
      if ENV["PEBBLE_AUTHZREUSE"] == "100"
        authorization.valid?.should be_true
        order.ready?.should be_true
      end
      PebbleBench.issue(client, [domain], "http-01")
    end

    it "reprend une commande déjà finalisée" do
      client = PebbleBench.registered
      key = Acme::Crypto::Key.generate
      order, chain = PebbleBench.issue(client, [PebbleBench.domain], "http-01", key)
      again = client.finalize_order(client.order(order.url), key, 30.seconds)
      client.certificate_chain(again, key).to_pem.should eq(chain.to_pem)
      expect_acme_error("certificateKeyMismatch") { client.certificate_chain(again, Acme::Crypto::Key.generate) }
    end

    it "choisit une chaîne alternative par le nom de sa racine" do
      client = PebbleBench.registered
      key = Acme::Crypto::Key.generate
      names = [PebbleBench.domain]
      order, chain = PebbleBench.issue(client, names, "http-01", key)
      chains = client.certificate_chains(order, key)
      chains.size.should eq(ENV["PEBBLE_ALTERNATE_ROOTS"].to_i + 1)
      chains.first.to_pem.should eq(chain.to_pem)

      issuer = chains.last.certificates.last.issuer_common_name.to_s
      chain.issued_by?(issuer).should be_false
      chosen = client.certificate_chain(order, key, preferred_issuer: issuer)
      chosen.to_pem.should eq(chains.last.to_pem)
      PebbleBench.verify(chosen, key, names).should eq(chains.size - 1)
    end

    it "désactive une autorisation" do
      client = PebbleBench.registered
      authorization = client.authorizations(client.create_order([PebbleBench.domain])).first
      client.deactivate_authorization(authorization).status.should eq("deactivated")
    end

    it "refuse un compte sans acceptation des conditions d'utilisation" do
      error = expect_acme_error("termsNotAgreed") { PebbleBench.client.create_account }
      error.params["terms"].should_not be_empty
    end
  end
end
