# Accès au banc lancé par `scripts/pebble.sh`.
module PebbleBench
  # Transport réel, qui note les `badNonce` reçus.
  class CountingTransport < Acme::HttpTransport
    getter bad_nonces = 0
    @transport = Acme::DefaultHttpTransport.new(ca_file: ENV["ACME_PEBBLE_CA"])

    def request(method : String, url : String, headers : HTTP::Headers, body : String) : {Int32, HTTP::Headers, String}
      response = @transport.request(method, url, headers, body)
      @bad_nonces += 1 if response[0] == 400 && response[2].includes?("badNonce")
      response
    end
  end

  def self.client(key = Acme::Crypto::Key.generate, transport = CountingTransport.new, **options) : Acme::Client
    Acme::Client.new(ENV["ACME_PEBBLE_DIRECTORY"], key, transport, **options, user_agent: "acme-spec/1")
  end

  # Client avec un compte neuf, lié à un compte externe si le banc l'exige.
  def self.registered(**options) : Acme::Client
    client = client(**options)
    external = external_account if client.directory.meta.external_account_required?
    client.create_account(contacts: ["mailto:test@example.net"], terms_agreed: true, external_account: external)
    client
  end

  def self.external_account : Acme::Client::ExternalAccount
    Acme::Client::ExternalAccount.new(ENV["ACME_PEBBLE_EAB_KID"], ENV["ACME_PEBBLE_EAB_HMAC"])
  end

  # Nom que les autres tests n'utilisent pas.
  def self.domain : String
    "#{Random::Secure.hex(6)}.example.net"
  end

  # Commande de gestion du serveur de défis.
  def self.challenge_server(action : String, data) : Nil
    response = HTTP::Client.post("#{ENV["ACME_PEBBLE_CHALLTESTSRV"]}/#{action}", body: data.to_json)
    raise "#{action} : #{response.status_code}" unless response.success?
  end

  # Publie la preuve d'un défi `http-01` ou `dns-01`.
  def self.publish(client : Acme::Client, authorization : Acme::Client::Authorization, challenge : Acme::Client::Challenge) : Nil
    proof = client.key_authorization(challenge)
    case challenge.type
    when "http-01" then challenge_server("add-http01", {token: challenge.token, content: proof})
    when "dns-01"
      challenge_server("set-txt", {host: "_acme-challenge.#{authorization.domain}.", value: Acme::Challenge.dns01_value(proof)})
    end
  end

  # Valide toutes les autorisations de la commande.
  def self.solve(client : Acme::Client, order : Acme::Client::Order, type : String) : Nil
    pending = client.authorizations(order).select(&.pending?)
    # Toutes les preuves d'abord : deux valeurs TXT peuvent partager un nom.
    pending.each { |authorization| publish(client, authorization, authorization.challenge(type)) }
    pending.each do |authorization|
      client.respond(authorization.challenge(type))
      client.wait_authorization(authorization, 30.seconds).valid?.should be_true
    end
  end

  # Émission complète. Renvoie la commande et sa chaîne, contrôlée par `openssl`.
  def self.issue(client : Acme::Client, names : Array(String), type : String,
                 key = Acme::Crypto::Key.generate) : {Acme::Client::Order, Acme::Crypto::CertificateChain}
    order = client.create_order(names)
    solve(client, order, type)
    order = client.finalize_order(order, key, 30.seconds)
    order.valid?.should be_true
    chain = client.certificate_chain(order, key)
    chain.leaf.names.sort.should eq(names.sort)
    verify(chain, key, names).should eq(0)
    {order, chain}
  end

  # Contrôle indépendant de la chaîne : signatures jusqu'à la racine, noms et
  # clé. Renvoie le numéro de la racine de Pebble qui convient.
  def self.verify(chain : Acme::Crypto::CertificateChain, key : Acme::Crypto::Key, names : Array(String)) : Int32
    directory = File.tempname("acme-pebble")
    Dir.mkdir(directory, 0o700)
    File.write("#{directory}/leaf", chain.leaf.to_pem)
    File.write("#{directory}/intermediates", chain.intermediates_pem)

    OpenSSLCli.run!(["x509", "-in", "#{directory}/leaf", "-noout", "-pubkey"])
      .should eq(OpenSSLCli.run!(["pkey", "-pubout"], key.to_pem))
    text = OpenSSLCli.run!(["x509", "-in", "#{directory}/leaf", "-noout", "-text"])
    names.each { |name| text.should contain("DNS:#{name}") }

    roots = (0..ENV["PEBBLE_ALTERNATE_ROOTS"].to_i).select do |index|
      File.write("#{directory}/root", root(index))
      OpenSSLCli.run(["verify", "-CAfile", "#{directory}/root", "-untrusted", "#{directory}/intermediates",
                      "#{directory}/leaf"]).success
    end
    roots.size.should eq(1)
    roots.first
  ensure
    FileUtils.rm_rf(directory) if directory
  end

  def self.root(index : Int32) : String
    Acme::DefaultHttpTransport.new(ca_file: ENV["ACME_PEBBLE_CA"])
      .request("GET", "#{ENV["ACME_PEBBLE_MANAGEMENT"]}/roots/#{index}", HTTP::Headers.new, "")[2]
  end
end
