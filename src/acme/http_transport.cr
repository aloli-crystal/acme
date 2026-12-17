require "http/client"
require "openssl"
require "uri"
require "./error"

module Acme
  # Transport HTTP du client. Une autre implémentation permet de tester sans
  # réseau.
  abstract class HttpTransport
    # Renvoie le statut, les en-têtes et le corps de la réponse.
    #
    # Un statut 4xx ou 5xx n'est pas une exception : `Client` l'interprète. Un
    # corps vide signifie « pas de corps » (`GET` et `HEAD`).
    abstract def request(
      method : String,
      url : String,
      headers : HTTP::Headers,
      body : String,
    ) : {Int32, HTTP::Headers, String}
  end

  # Implémentation par défaut, au-dessus de `HTTP::Client`.
  #
  # HTTPS est obligatoire (RFC 8555, section 6.1) et le certificat du serveur est
  # toujours vérifié : aucune option ne désactive cette vérification. Les
  # redirections ne sont pas suivies. Chaque requête ouvre sa propre connexion :
  # une connexion gardée pendant une attente risquerait d'être fermée par le
  # serveur, et une requête signée ne se rejoue pas.
  #
  # Lève `Acme::Error` avec l'un de ces codes :
  #
  # * `invalidUrl` : URL mal formée, sans `https`, ou avec un identifiant de
  #   connexion (paramètre `url`) ;
  # * `connectionFailed`, `connectionTimeout`, `tlsFailure`,
  #   `invalidHttpResponse` : échec de l'échange (paramètres `host` et `reason`) ;
  # * `responseTooLarge` : réponse plus longue que `max_response_size`
  #   (paramètres `host` et `limit`) ;
  # * `invalidCaFile` : fichier d'autorités illisible (paramètre `path`).
  class DefaultHttpTransport < HttpTransport
    # Une chaîne de certificats ou une commande de 100 noms tiennent largement
    # dans cette taille.
    MAX_RESPONSE_SIZE = 1024 * 1024

    # *ca_file* est un fichier PEM d'autorités racines à accepter en plus de
    # celles du système : banc de test ou autorité privée.
    #
    # *read_timeout* s'applique à chaque attente de données, et non à l'échange
    # entier.
    def initialize(*, ca_file : String? = nil, @connect_timeout : Time::Span = 10.seconds,
                   @read_timeout : Time::Span = 30.seconds, @max_response_size : Int32 = MAX_RESPONSE_SIZE)
      # Vérification du certificat et du nom d'hôte, par défaut dans Crystal.
      @tls = OpenSSL::SSL::Context::Client.new
      add_authorities(ca_file) if ca_file
    end

    def request(method : String, url : String, headers : HTTP::Headers,
                body : String) : {Int32, HTTP::Headers, String}
      uri, host = parse(url)
      # Pas de réponse compressée : la taille lue est la taille reçue.
      headers = headers.dup
      headers["Accept-Encoding"] = "identity"
      headers["Connection"] = "close"

      exchange(host) do
        client = HTTP::Client.new(host, uri.port, @tls)
        begin
          client.connect_timeout = @connect_timeout
          client.read_timeout = @read_timeout
          client.write_timeout = @read_timeout
          client.exec(method, uri.request_target, headers, body.empty? ? nil : body) do |response|
            {response.status_code, response.headers, read_body(response, host)}
          end
        ensure
          client.close
        end
      end
    end

    private def add_authorities(path : String) : Nil
      @tls.ca_certificates = path
    rescue error : OpenSSL::Error
      raise Error.new("invalidCaFile", {"path" => path}, error)
    end

    # L'URL peut venir du serveur : un espace ou un retour à la ligne
    # permettrait de fabriquer des en-têtes.
    private def parse(url : String) : {URI, String}
      if url.each_byte.all? { |byte| 0x21 <= byte <= 0x7e }
        uri = URI.parse(url)
        host = uri.host
        if uri.scheme.try(&.downcase) == "https" && host && !host.empty? && uri.user.nil? && uri.password.nil?
          return {uri, host}
        end
      end
      raise Error.new("invalidUrl", {"url" => Error.printable(url)})
    rescue error : URI::Error
      raise Error.new("invalidUrl", {"url" => Error.printable(url)}, error)
    end

    private def read_body(response : HTTP::Client::Response, host : String) : String
      io = response.body_io?
      return "" unless io

      content = IO::Memory.new
      buffer = Bytes.new(8192)
      # `read` livre les octets bruts, quel que soit le jeu de caractères annoncé.
      while (count = io.read(buffer)) > 0
        if content.bytesize + count > @max_response_size
          raise Error.new("responseTooLarge", {"host" => host, "limit" => @max_response_size.to_s})
        end
        content.write(buffer[0, count])
      end
      content.to_s
    end

    # Transforme les exceptions de la bibliothèque standard en erreurs typées.
    # Leur message ne contient ni en-tête ni corps de la requête.
    private def exchange(host : String, &)
      yield
    rescue error : Error
      raise error
    rescue error : IO::TimeoutError
      raise failure("connectionTimeout", host, error)
    rescue error : OpenSSL::Error
      raise failure("tlsFailure", host, error)
    rescue error : IO::Error
      raise failure("connectionFailed", host, error)
    rescue error
      # `HTTP::Client` lève une `Exception` simple pour une réponse mal formée.
      raise failure("invalidHttpResponse", host, error)
    end

    private def failure(code : String, host : String, cause : Exception) : Error
      Error.new(code, {"host" => host, "reason" => Error.printable(cause.message.to_s)}, cause)
    end
  end
end
