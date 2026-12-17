require "http/headers"
require "./challenge"
require "./crypto"
require "./error"
require "./http_transport"
require "./jose"
require "./client/directory"
require "./client/external_account"
require "./client/resources"
require "./client/accounts"
require "./client/orders"

module Acme
  # Client d'une autorité ACME, pour un compte.
  #
  # Aucun état n'est global : un programme crée un client par couple autorité et
  # compte. Un client ne se partage pas entre fils d'exécution.
  class Client
    # Réponse HTTP réussie, avec l'URL demandée.
    record Response, url : String, status : Int32, headers : HTTP::Headers, body : String do
      # Délai demandé par l'en-tête Retry-After.
      def retry_after : Time::Span?
        Client.retry_after(headers)
      end
    end

    # Nombre de nouvelles tentatives après un `badNonce`, par requête.
    MAX_NONCE_RETRIES = 10

    getter directory_url : String

    # URL du compte, une fois connue : donnée au constructeur, ou trouvée par
    # `find_account` ou `create_account`.
    getter account_url : String?

    @directory : Directory?
    @nonces = [] of String
    @user_agent : String

    # *key* est la clé du compte, qui ne doit servir à aucun certificat
    # (RFC 8555, section 11.1). *account_url* reprend un compte déjà créé, sans
    # requête.
    #
    # *user_agent* est ajouté devant celui de la bibliothèque, par exemple
    # `"bezel/0.1.0"`. *language* est la valeur de `Accept-Language` : la langue
    # souhaitée pour les explications de l'autorité (RFC 8555, section 6.1).
    def initialize(@directory_url : String, @key : Crypto::Key,
                   @transport : HttpTransport = DefaultHttpTransport.new,
                   *, @account_url : String? = nil, user_agent : String? = nil, @language : String = "en",
                   @max_nonce_retries : Int32 = MAX_NONCE_RETRIES)
      @user_agent = "#{"#{user_agent} " if user_agent}acme/#{VERSION} Crystal/#{Crystal::VERSION}"
    end

    # Répertoire de l'autorité, demandé une fois puis gardé.
    def directory : Directory
      @directory ||= begin
        response = request("GET", @directory_url)
        parse(response) { Directory.new(response.body) }
      end
    end

    # Ni la clé, ni les nonces.
    def to_s(io : IO) : Nil
      io << "#<" << self.class.name << ' ' << @directory_url << '>'
    end

    # :ditto:
    def inspect(io : IO) : Nil
      to_s(io)
    end

    # :ditto:
    def pretty_print(pp : PrettyPrint) : Nil
      pp.text(to_s)
    end

    # Convertit un en-tête Retry-After, en secondes ou en date (RFC 9110,
    # section 10.2.3). Renvoie `nil` s'il est absent ou illisible, et zéro pour
    # une date passée.
    def self.retry_after(headers : HTTP::Headers, now : Time = Time.utc) : Time::Span?
      return unless value = headers["Retry-After"]?.try(&.strip)
      if value.matches?(/\A[0-9]+\z/)
        value.to_i?.try(&.seconds)
      elsif date = HTTP.parse_time(value)
        {date - now, Time::Span.zero}.max
      end
    end

    # Envoie une requête signée (RFC 8555, section 6.2).
    #
    # Sans *kid*, la requête porte la clé publique. *payload* vide donne une
    # requête « POST-as-GET » (section 6.3).
    #
    # Après un `badNonce`, la requête est signée de nouveau avec le nonce de la
    # réponse (section 6.5). Aucune autre erreur n'est retentée.
    protected def post(url : String, payload : String, *, kid : String?,
                       accept : String = "application/json", key : Crypto::Key = @key) : Response
      nonce = next_nonce
      attempts = 0
      loop do
        body = JOSE.sign(key, payload, url, nonce, kid)
        begin
          return request("POST", url, body, accept)
        rescue error : BadNonce
          attempts += 1
          raise error if attempts > @max_nonce_retries
          # `request` vient de ranger le nonce de la réponse en dernier.
          nonce = next_nonce
        end
      end
    end

    # URL de la ressource *name* du répertoire. Lève `unsupportedResource` si
    # l'autorité ne la propose pas.
    protected def resource(name : String) : String
      directory.url?(name) || raise Error.new("unsupportedResource", {"resource" => name, "url" => @directory_url})
    end

    # Exécute le bloc, qui lit le corps de *response*. Un corps inattendu lève
    # `invalidResponse`.
    protected def parse(response : Response, &)
      yield
    rescue error : JSON::ParseException | TypeCastError
      raise invalid_response(response.url, "body", error)
    end

    protected def invalid_response(url : String, field : String, cause : Exception? = nil) : Error
      Error.new("invalidResponse", {"url" => Error.printable(url), "field" => field}, cause)
    end

    # Nonce le plus récent, ou un nouveau (RFC 8555, section 7.2).
    private def next_nonce : String
      if nonce = @nonces.pop?
        return nonce
      end
      url = resource("newNonce")
      request("HEAD", url)
      @nonces.pop? || raise Error.new("noNonce", {"url" => Error.printable(url)})
    end

    private def request(method : String, url : String, body : String = "", accept : String = "application/json") : Response
      headers = HTTP::Headers{
        "User-Agent"      => @user_agent,
        "Accept-Language" => @language,
        "Accept"          => accept,
      }
      # Type obligatoire (RFC 8555, section 6.2).
      headers["Content-Type"] = "application/jose+json" unless body.empty?

      status, headers, content = @transport.request(method, url, headers, body)
      store_nonce(headers)
      case status
      when 200..299
        Response.new(url, status, headers, content)
      when 400..
        raise ProblemError.build(status, read_problem(content), url, Client.retry_after(headers))
      else
        raise Error.new("unexpectedStatus", {"url" => Error.printable(url), "status" => status.to_s})
      end
    end

    # Un nonce mal formé est ignoré (RFC 8555, section 6.5.1).
    private def store_nonce(headers : HTTP::Headers) : Nil
      return unless nonce = headers["Replay-Nonce"]?
      @nonces << nonce if !nonce.empty? && JOSE.base64url?(nonce)
    end

    # Une réponse d'erreur peut venir d'un intermédiaire, sans document
    # « problem » : le corps est alors ignoré.
    private def read_problem(body : String) : Problem
      Problem.from_json(body)
    rescue JSON::ParseException
      Problem.new
    end
  end
end
