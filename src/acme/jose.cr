require "base64"
require "digest/sha256"
require "json"
require "./crypto"

module Acme
  # base64url, JWK, empreinte et signatures JWS (RFC 7515, 7517 et 7638).
  #
  # Le module ne connaît aucun type de clé : `Crypto::Key` fournit
  # l'algorithme, les membres publics et la signature.
  module JOSE
    # Encode en base64url, sans `=` final (RFC 7515, section 2).
    def self.base64url(data : String | Bytes) : String
      Base64.urlsafe_encode(data, padding: false)
    end

    # Décode du base64url. Lève `Acme::Error` de code `invalidBase64url` pour
    # tout autre caractère, dont le `=` final (RFC 8555, section 6.1), les
    # espaces et les caractères `+` et `/`, pour une longueur impossible, et pour
    # un encodage non canonique (bits de bourrage non nuls : RFC 4648,
    # section 3.5).
    def self.base64url_decode(text : String) : Bytes
      raise Error.new("invalidBase64url") unless base64url?(text) && text.bytesize % 4 != 1
      data = Base64.decode(text)
      raise Error.new("invalidBase64url") unless base64url(data) == text
      data
    end

    # Vrai si *text* ne contient que des caractères de l'alphabet base64url. Une
    # chaîne vide convient.
    def self.base64url?(text : String) : Bool
      text.each_byte.all? do |byte|
        byte == 0x2d || byte == 0x5f || byte.unsafe_chr.ascii_alphanumeric?
      end
    end

    # JWK public en JSON : membres obligatoires seuls, triés, sans espace. C'est
    # la forme que l'empreinte exige (RFC 7638, section 3).
    def self.jwk(key : Crypto::Key) : String
      JSON.build { |json| write_jwk(json, key) }
    end

    # Empreinte SHA-256 de la clé publique, en base64url (RFC 7638).
    def self.thumbprint(key : Crypto::Key) : String
      base64url(Digest::SHA256.digest(jwk(key)))
    end

    # Corps JSON d'une requête ACME : JWS aplatie, signée par `key`
    # (RFC 8555, section 6.2).
    #
    # Sans `kid`, l'en-tête protégé porte `jwk` ; sinon il porte `kid`.
    # `payload` vide donne une requête « POST-as-GET » (section 6.3), à ne pas
    # confondre avec `{}`, qui sert à déclencher un défi.
    #
    # Lève `invalidNonce` si *nonce* est vide ou hors de l'alphabet base64url
    # (section 6.5.2), `invalidUrl` (paramètre `url`) ou `invalidKid` (paramètre
    # `kid`) si l'un d'eux est vide ou n'est pas en UTF-8 valide.
    def self.sign(key : Crypto::Key, payload : String, url : String,
                  nonce : String, kid : String? = nil) : String
      raise Error.new("invalidNonce") if nonce.empty? || !base64url?(nonce)
      raise Error.new("invalidUrl", {"url" => Error.printable(url)}) if url.empty? || !url.valid_encoding?
      if kid && (kid.empty? || !kid.valid_encoding?)
        raise Error.new("invalidKid", {"kid" => Error.printable(kid)})
      end
      header = JSON.build do |json|
        json.object do
          json.field "alg", key.jws_algorithm
          if kid
            json.field "kid", kid
          else
            json.field("jwk") { write_jwk(json, key) }
          end
          json.field "nonce", nonce
          json.field "url", url
        end
      end
      encoded_header, encoded_payload, signature = parts(key, header, payload)

      JSON.build do |json|
        json.object do
          json.field "protected", encoded_header
          json.field "payload", encoded_payload
          json.field "signature", signature
        end
      end
    end

    # JWS compacte (RFC 7515, section 7.1), avec `alg` pour seul en-tête. ACME ne
    # l'utilise pas.
    def self.compact(key : Crypto::Key, payload : String) : String
      parts(key, {"alg" => key.jws_algorithm}.to_json, payload).join('.')
    end

    # En-tête, contenu et signature, en base64url. La signature porte sur les
    # deux premiers, séparés par un point (RFC 7515, section 5.1).
    private def self.parts(key : Crypto::Key, header : String, payload : String) : {String, String, String}
      encoded_header = base64url(header)
      encoded_payload = base64url(payload)
      signature = key.sign("#{encoded_header}.#{encoded_payload}".to_slice)
      {encoded_header, encoded_payload, base64url(signature)}
    end

    # Le tri ne suppose rien de l'ordre donné par `public_jwk`.
    private def self.write_jwk(json : JSON::Builder, key : Crypto::Key) : Nil
      members = key.public_jwk
      json.object do
        members.keys.sort!.each { |name| json.field name, members[name] }
      end
    end
  end
end
