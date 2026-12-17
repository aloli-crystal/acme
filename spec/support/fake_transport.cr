# Transport simulé : répond dans l'ordre avec les réponses préparées, et garde
# les requêtes reçues.
class FakeTransport < Acme::HttpTransport
  record Request, method : String, url : String, headers : HTTP::Headers, body : String do
    # En-tête protégé de la JWS.
    def protected_header : JSON::Any
      JSON.parse(Acme::JOSE.base64url_decode(JSON.parse(body)["protected"].as_s).to_s_utf8)
    end

    # Contenu de la JWS, en texte.
    def payload : String
      Acme::JOSE.base64url_decode(JSON.parse(body)["payload"].as_s).to_s_utf8
    end
  end

  getter requests = [] of Request
  @responses = [] of {Int32, HTTP::Headers, String}

  def reply(status : Int32, body : String = "", **headers) : self
    fields = HTTP::Headers.new
    headers.each { |name, value| fields[name.to_s.gsub('_', '-')] = value }
    @responses << {status, fields, body}
    self
  end

  def problem(status : Int32, code : String, detail : String? = nil, **headers) : self
    reply(status, {type: "urn:ietf:params:acme:error:#{code}", detail: detail}.to_json, **headers)
  end

  def request(method : String, url : String, headers : HTTP::Headers, body : String) : {Int32, HTTP::Headers, String}
    @requests << Request.new(method, url, headers.dup, body)
    @responses.shift? || raise "requête inattendue : #{method} #{url}"
  end

  def finished? : Bool
    @responses.empty?
  end
end

struct Slice(T)
  # Texte UTF-8 de ces octets.
  def to_s_utf8 : String
    String.new(self)
  end
end

DIRECTORY_URL  = "https://ca.test/dir"
DIRECTORY_JSON = {
  newNonce:   "https://ca.test/nonce",
  newAccount: "https://ca.test/account",
  newOrder:   "https://ca.test/order",
  meta:       {termsOfService: "https://ca.test/terms", caaIdentities: ["ca.test"]},
}.to_json
