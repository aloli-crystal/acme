module Acme
  # Autorisation refusée : un défi a échoué, ou elle n'est plus utilisable.
  #
  # Code `authorizationFailed`, avec les paramètres `domain`, `status` et `url`,
  # et si l'autorité donne une explication `challenge`, `problem` (code du
  # problème), `type` et `detail`.
  class AuthorizationFailed < Error
    getter authorization : Client::Authorization

    def initialize(@authorization : Client::Authorization)
      params = {
        "domain" => Error.printable(@authorization.domain),
        "status" => Error.printable(@authorization.status),
        "url"    => Error.printable(@authorization.url),
      }
      if challenge = failed_challenge
        params["challenge"] = Error.printable(challenge.type)
      end
      if problem = self.problem
        params["problem"] = problem.code
        params.merge!(problem.to_params)
      end
      super("authorizationFailed", params)
    end

    # Explication de l'autorité, si elle en donne une.
    def problem : Problem?
      failed_challenge.try(&.error)
    end

    private def failed_challenge : Client::Challenge?
      @authorization.challenges.find(&.error)
    end
  end

  # Commande refusée, alors que ses autorisations ont pu réussir.
  #
  # Code `orderFailed`, avec les paramètres `names` et `url`, et si l'autorité
  # donne une explication `problem` (code du problème), `type` et `detail`.
  class OrderFailed < Error
    getter order : Client::Order

    def initialize(@order : Client::Order)
      params = {
        "names" => Error.printable(@order.names.join(", ")),
        "url"   => Error.printable(@order.url),
      }
      if problem = self.problem
        params["problem"] = problem.code
        params.merge!(problem.to_params)
      end
      super("orderFailed", params)
    end

    # Explication de l'autorité, si elle en donne une.
    def problem : Problem?
      @order.error
    end
  end

  class Client
    # Attente entre deux interrogations, quand l'autorité n'en demande aucune :
    # elle double à chaque fois, entre ces deux bornes.
    MIN_POLL_DELAY = 1.second
    MAX_POLL_DELAY = 10.seconds

    # Chaînes alternatives lues, au plus.
    MAX_ALTERNATE_CHAINS = 10

    # Commande un certificat pour *names*, noms DNS avec ou sans `*.`
    # (RFC 8555, section 7.4).
    #
    # Lève `noName` ou `invalidName` sans rien envoyer, pour les noms que
    # `Crypto.csr` refuserait plus tard.
    def create_order(names : Array(String)) : Order
      # La CSR n'est pas gardée : seul compte le contrôle des noms, qui évite
      # une commande impossible à finaliser.
      Crypto.csr(@key, names)
      # Même normalisation que la CSR.
      names = names.map(&.downcase).uniq!

      payload = {identifiers: names.map { |name| Identifier.dns(name) }}.to_json
      response = post(resource("newOrder"), payload, kid: kid)
      order = read_order(response, location(response))
      unless order.names.map(&.downcase).sort! == names.sort
        raise invalid_response(response.url, "identifiers")
      end
      order
    end

    # État actuel de la commande *url*.
    def order(url : String) : Order
      read_order(post_as_get(url), url)
    end

    # Autorisations de *order*. Seules celles qui répondent `true` à `pending?`
    # demandent de relever un défi.
    #
    # `example.net` et `*.example.net` donnent deux autorisations de même
    # `domain`, chacune avec son défi et son `token`.
    def authorizations(order : Order) : Array(Authorization)
      order.authorization_urls.map { |url| authorization(url) }
    end

    # État actuel de l'autorisation *url*.
    def authorization(url : String) : Authorization
      read_authorization(post_as_get(url), url)
    end

    # Key authorization de *challenge* (RFC 8555, section 8.1) : contenu à
    # publier pour HTTP-01, ou à passer à `Acme::Challenge.dns01_value` pour
    # DNS-01. Lève `invalidToken` si le token est absent ou mal formé.
    def key_authorization(challenge : Challenge) : String
      Acme::Challenge.key_authorization(challenge.token || "", @key)
    end

    # Annonce à l'autorité que *challenge* est prêt (RFC 8555, section 7.5.1).
    # La preuve doit déjà être visible du réseau.
    def respond(challenge : Challenge) : Challenge
      response = post(challenge.url, "{}", kid: kid)
      parse(response) { Challenge.from_json(response.body) }
    end

    # Attend que *authorization* soit valide, et la renvoie.
    #
    # Lève `AuthorizationFailed` si l'autorité la refuse, ou `waitTimeout`
    # (paramètres `resource`, `url` et `timeout`, en secondes).
    def wait_authorization(authorization : Authorization, timeout : Time::Span = 2.minutes) : Authorization
      url = authorization.url
      poll("authorization", url, timeout) do |response|
        current = read_authorization(response, url)
        case current.status
        when "valid"   then current
        when "pending" then nil
        else                raise AuthorizationFailed.new(current)
        end
      end
    end

    # Renonce à *authorization* (RFC 8555, section 7.5.2), par exemple pour ne
    # pas laisser en attente celles d'une commande abandonnée.
    def deactivate_authorization(authorization : Authorization) : Authorization
      url = authorization.url
      read_authorization(post(url, %({"status":"deactivated"}), kid: kid), url)
    end

    # Attend que *order* soit prête, envoie la CSR signée par
    # *certificate_key*, puis attend l'émission (RFC 8555, section 7.4).
    #
    # Les noms de la CSR sont ceux de la commande. Une commande déjà finalisée
    # n'est pas renvoyée : après une interruption, rappeler cette méthode avec
    # la même clé reprend où elle en était. *timeout* couvre chacune des deux
    # attentes.
    #
    # Lève `accountKeyReuse` si *certificate_key* est la clé du compte (RFC 8555,
    # section 11.1), `OrderFailed`, ou `waitTimeout`.
    def finalize_order(order : Order, certificate_key : Crypto::Key, timeout : Time::Span = 2.minutes) : Order
      raise Error.new("accountKeyReuse") if certificate_key.public_jwk == @key.public_jwk
      csr = Crypto.csr(certificate_key, order.names)

      current = wait_order(order.url, timeout) { |state| !state.pending? }
      return current if current.valid?
      return wait_order(order.url, timeout, &.valid?) if current.processing?

      response = post(current.finalize_url, {csr: JOSE.base64url(csr)}.to_json, kid: kid)
      wait_order(order.url, timeout, response, &.valid?)
    end

    # Télécharge la chaîne de certificats de *order* (RFC 8555, section 7.4.2).
    #
    # *preferred_issuer* est le nom commun de l'autorité racine souhaitée, par
    # exemple `"ISRG Root X1"`. Si la chaîne par défaut n'y mène pas, les
    # alternatives sont essayées ; si aucune ne convient ou ne se lit, la chaîne
    # par défaut est renvoyée. `CertificateChain#issued_by?` permet de le
    # constater.
    #
    # Lève `certificateNotReady` (paramètre `url`) si la commande n'est pas
    # finalisée, `invalidCertificateChain`, ou `certificateKeyMismatch` si le
    # certificat ne porte pas la clé publique de *certificate_key*.
    def certificate_chain(order : Order, certificate_key : Crypto::Key,
                          preferred_issuer : String? = nil) : Crypto::CertificateChain
      default, alternates = download(order, certificate_key)
      return default if preferred_issuer.nil? || default.issued_by?(preferred_issuer)
      alternates.each do |url|
        chain = read_chain(download_chain(url), certificate_key)
        return chain if chain.issued_by?(preferred_issuer)
      rescue Error
        # Le certificat est émis : une alternative en panne ne doit pas le
        # faire perdre.
      end
      default
    end

    # Toutes les chaînes proposées, celle par défaut en premier. Mêmes erreurs
    # que `certificate_chain`.
    def certificate_chains(order : Order, certificate_key : Crypto::Key) : Array(Crypto::CertificateChain)
      default, alternates = download(order, certificate_key)
      [default] + alternates.map { |url| read_chain(download_chain(url), certificate_key) }
    end

    # URL des liens de relation *rel* dans les en-têtes `Link` (RFC 8288). Une
    # URL relative se résout par rapport à *base*.
    protected def self.links(headers : HTTP::Headers, rel : String, base : String) : Array(String)
      return [] of String unless values = headers.get?("Link")
      values.flat_map do |value|
        value.scan(/<([^>]*)>((?:[^",]|"[^"]*")*+)/).compact_map do |link|
          # Paramètre par paramètre : un titre entre guillemets peut contenir
          # « rel= ».
          relation = link[2].scan(/;\s*([^\s=;,"]+)\s*(?:=\s*(?:"([^"]*)"|([^\s;,"]*)))?/)
            .find { |parameter| parameter[1].downcase == "rel" }
          next unless relation
          next unless (relation[2]? || relation[3]? || "").downcase.split.includes?(rel)
          # Une URL absolue reste telle quelle (RFC 8555, section 6.4).
          link[1].matches?(/\A[a-z][a-z0-9+.-]*:/i) ? link[1] : URI.parse(base).resolve(link[1]).to_s
        end
      end
    rescue URI::Error
      [] of String
    end

    # Points d'entrée du temps, remplacés dans les tests.
    protected def now : Time::Instant
      Time.instant
    end

    protected def pause(delay : Time::Span) : Nil
      sleep delay
    end

    private def download(order : Order, certificate_key : Crypto::Key) : {Crypto::CertificateChain, Array(String)}
      url = order.certificate_url || raise Error.new("certificateNotReady", {"url" => Error.printable(order.url)})
      response = download_chain(url)
      alternates = Client.links(response.headers, "alternate", url).uniq!.first(MAX_ALTERNATE_CHAINS)
      {read_chain(response, certificate_key), alternates}
    end

    private def download_chain(url : String) : Response
      post(url, "", kid: kid, accept: "application/pem-certificate-chain")
    end

    private def read_chain(response : Response, certificate_key : Crypto::Key) : Crypto::CertificateChain
      chain = Crypto::CertificateChain.from_pem(response.body)
      unless chain.leaf.for_key?(certificate_key)
        raise Error.new("certificateKeyMismatch", {"url" => Error.printable(response.url)})
      end
      chain
    end

    # URL du compte, pour l'en-tête `kid`.
    private def kid : String
      @account_url || raise Error.new("noAccount")
    end

    private def post_as_get(url : String) : Response
      post(url, "", kid: kid)
    end

    private def location(response : Response) : String
      response.headers["Location"]?.presence || raise invalid_response(response.url, "Location")
    end

    private def read_order(response : Response, url : String) : Order
      order = parse(response) { Order.from_json(response.body) }
      order.url = url
      order
    end

    private def read_authorization(response : Response, url : String) : Authorization
      authorization = parse(response) { Authorization.from_json(response.body) }
      authorization.url = url
      authorization
    end

    private def wait_order(url : String, timeout : Time::Span, first : Response? = nil, & : Order -> Bool) : Order
      poll("order", url, timeout, first) do |response|
        order = read_order(response, url)
        raise OrderFailed.new(order) if order.invalid?
        order if yield order
      end
    end

    # Interroge *url* jusqu'à ce que le bloc renvoie une valeur. *first* est une
    # réponse déjà reçue, à examiner d'abord.
    #
    # Le délai demandé par Retry-After est respecté : s'il dépasse le temps
    # restant, l'attente s'arrête tout de suite.
    private def poll(resource : String, url : String, timeout : Time::Span, first : Response? = nil, &)
      deadline = now + timeout
      delay = MIN_POLL_DELAY
      response = first
      loop do
        response ||= post_as_get(url)
        result = yield response
        return result if result

        remaining = deadline - now
        if retry_after = response.retry_after
          wait = {retry_after, MIN_POLL_DELAY}.max
        else
          wait = {delay, remaining}.min
          delay = {delay * 2, MAX_POLL_DELAY}.min
        end
        if remaining <= Time::Span.zero || wait > remaining
          raise Error.new("waitTimeout", {
            "resource" => resource, "url" => Error.printable(url), "timeout" => timeout.total_seconds.to_i64.to_s,
          })
        end
        pause(wait)
        response = nil
      end
    end
  end
end
